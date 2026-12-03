import json
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from measureaccord.api import Server


EXAMPLE = json.loads(
    (Path(__file__).resolve().parents[1] / "examples" / "temperature.json").read_text(encoding="utf-8")
)


class Harness(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = Path(self.temp.name) / "catalog.sqlite"
        self.start()
        for entry in EXAMPLE["records"]:
            self.assertEqual(self.call(entry["resource"], entry["body"])[0], 201)

    def start(self):
        self.server = Server(("127.0.0.1", 0), self.database)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02})
        self.thread.start()
        self.addCleanup(self.stop, self.server, self.thread)

    @staticmethod
    def stop(server, thread):
        if thread.is_alive():
            server.shutdown()
            thread.join(timeout=3)
            server.server_close()

    def call(self, route, body=None, raw=None):
        data = json.dumps(body).encode("utf-8") if body is not None else raw
        headers = {"Content-Type": "application/json"} if data is not None else {}
        request = Request(f"http://127.0.0.1:{self.server.server_port}/{route}", data, headers)
        try:
            response = urlopen(request, timeout=5)
        except HTTPError as exc:
            response = exc
        with response:
            return response.status, json.load(response)

    def preview(self, **changes):
        status, result = self.call("assessments/preview", {**EXAMPLE["query"], **changes})
        self.assertEqual(status, 200)
        return result

    def register(self, resource, **body):
        status, result = self.call(resource, body)
        self.assertEqual(status, 201, result)
        return result


class HTTPScenarios(Harness):

    def test_duplicate_issuance_and_replay_after_backdated_partial_revocation(self):
        self.assertEqual(self.call("health"), (200, {"status": "ok"}))
        preview = self.preview()
        self.assertEqual(preview["status"], "MULTIPLE_PATHS")
        self.assertEqual([p["certificates"] for p in preview["paths"]],
                         [["P-BENCH", "B-REF"], ["P-DIRECT"]])
        self.assertEqual(preview["observed"]["value"], "293.15")
        self.assertEqual(preview["observed"]["standard_uncertainty"], "0.05")
        self.assertEqual(preview["paths"][0]["steps"][0]["output"]["value"], "293.25")
        self.assertEqual(preview["paths"][1]["steps"][0]["recognition_paths"],
                         [["review-transfer", "transfer-reference"]])
        status, proof = self.call("proofs", EXAMPLE["query"])
        self.assertEqual(status, 201)
        self.assertEqual(proof["assessment"], preview)
        self.assertEqual(self.call("proofs", EXAMPLE["query"]), (201, proof))

        self.assertEqual(self.call("revocations", EXAMPLE["revocation"])[0], 201)
        current = self.preview()
        self.assertEqual(current["status"], "UNIQUE_PATH")
        self.assertEqual(current["paths"][0]["certificates"], ["P-DIRECT"])
        self.assertIn(
            {"prefix": [], "certificate": "P-BENCH", "reason": "certificate_revoked",
             "revocations": ["withdraw-bench"]},
            current["rejections"],
        )
        self.assertGreater(current["cutoff"], proof["assessment"]["cutoff"])

        self.stop(self.server, self.thread)
        self.start()
        self.assertEqual(self.call(f"proofs/{proof['id']}"), (200, proof))
        status, verified = self.call(f"proofs/{proof['id']}/verify")
        self.assertEqual(status, 200)
        self.assertTrue(verified["digest_matches"])
        self.assertTrue(verified["replay_matches"])
        self.assertTrue(verified["valid"])

    def test_withdrawn_recognition_and_cutoff_boundary(self):
        revocation = {
            "id": "withdraw-recognition", "target_kind": "recognitions",
            "target": "transfer-reference", "effective_at": "2026-06-02T00:00:00Z",
            "reason": "Scope expired early.",
        }
        self.assertEqual(self.call("revocations", revocation)[0], 201)
        self.assertEqual(self.preview(at="2026-06-01T23:59:59.999999Z")["status"], "MULTIPLE_PATHS")
        result = self.preview()
        self.assertEqual(result["status"], "NO_EVIDENCE")
        self.assertIn({"prefix": ["P-BENCH"], "certificate": "B-REF",
                       "reason": "issuer_not_recognized"}, result["rejections"])
        self.assertEqual(self.preview(at="2026-06-01T07:59:59Z")["reason"],
                         "reading_not_yet_observed")
        expired = self.preview(at="2027-01-01T00:00:00Z")
        self.assertEqual(expired["status"], "NO_EVIDENCE")
        self.assertEqual({item["reason"] for item in expired["rejections"]},
                         {"certificate_outside_validity"})

    def test_envelope_boundaries_and_cycle(self):
        reading = next(entry["body"] for entry in EXAMPLE["records"] if entry["resource"] == "readings")
        for key, uncertainty in (("at-boundary", "0.01"), ("crosses-boundary", "0.02")):
            self.assertEqual(self.call("readings", {**reading, "id": key, "value": "-29.99",
                                                    "standard_uncertainty": uncertainty})[0], 201)
        self.assertEqual(self.preview(reading="at-boundary")["status"], "UNIQUE_PATH")
        self.assertEqual(self.preview(reading="crosses-boundary")["status"], "NO_EVIDENCE")
        bench = next(entry["body"] for entry in EXAMPLE["records"]
                     if entry["body"]["id"] == "P-BENCH")
        self.assertEqual(self.call("certificates", {**bench, "id": "cycle", "source": "bench",
                                                     "target": "probe"})[0], 201)
        self.assertEqual(len(self.preview()["paths"]), 2)

    def test_bad_input_conflict_and_length_units(self):
        self.assertEqual(self.call("labs", raw=b'{"id":"a","id":"b","name":"x"}')[0], 400)
        self.assertEqual(self.call("labs", {"id": "review", "name": "Duplicate"})[0], 409)
        self.assertEqual(self.call("instruments", {"id": "missing", "lab": "unknown", "unit": "m",
                                                   "min": "0", "max": "1"})[0], 404)
        for key in ("caliper", "block"):
            self.assertEqual(self.call("instruments", {"id": key, "lab": "review", "unit": "mm",
                                                      "min": "0", "max": "30"})[0], 201)
        cert = {"id": "c-length", "source": "caliper", "target": "block", "issuer": "review",
                "input_unit": "cm", "output_unit": "um", "min": "1", "max": "2",
                "scale": "-1", "offset": "0.03", "standard_uncertainty": "40",
                "from": "2026-01-01T00:00:00Z", "until": "2027-01-01T00:00:00Z"}
        self.assertEqual(self.call("certificates", cert)[0], 201)
        reading = {"id": "read-length", "instrument": "caliper", "unit": "mm", "value": "15",
                   "standard_uncertainty": "0.03", "observed_at": "2026-06-01T08:00:00Z"}
        self.assertEqual(self.call("readings", reading)[0], 201)
        self.assertEqual(self.call("readings", {**reading, "id": "bad", "unit": "K"})[0], 400)
        decision = self.preview(reading="read-length", target="block")
        self.assertEqual(decision["canonical_unit"], "m")
        self.assertEqual(decision["status"], "UNIQUE_PATH")
        self.assertEqual(decision["paths"][0]["result"],
                         {"value": "0.015", "standard_uncertainty": "0.000050",
                          "min": "0.014950", "max": "0.015050"})

    def test_verifier_distinguishes_tampered_output(self):
        _, proof = self.call("proofs", EXAMPLE["query"])
        proof["assessment"]["status"] = "UNIQUE_PATH"
        with sqlite3.connect(self.database) as db:
            db.execute("UPDATE proofs SET body = ? WHERE id = ?", (json.dumps(proof), proof["id"]))
        status, result = self.call(f"proofs/{proof['id']}/verify")
        self.assertEqual(status, 200)
        self.assertFalse(result["digest_matches"])
        self.assertFalse(result["replay_matches"])
        self.assertFalse(result["valid"])


DRIFT_CERTIFICATE = {
    "id": "DRIFT",
    "source": "probe",
    "target": "reference",
    "issuer": "review",
    "input_unit": "degC",
    "output_unit": "K",
    "min": "-30",
    "max": "100",
    "scale": "1",
    "offset": "0",
    "standard_uncertainty": "0.02",
    "from": "2026-01-01T00:00:00Z",
    "until": "2027-01-01T00:00:00Z",
    "temperature_coefficient": "0.01",
    "reference_temperature": "293.15",
    "temperature_window": "PT15M",
}


class DriftScenarios(Harness):
    """Ambient compensation for drift-bearing certificates."""

    def ambient(self, **body):
        return self.register("ambients", **body)

    def test_compensation_propagates_temperature_uncertainty(self):
        self.register("certificates", **DRIFT_CERTIFICATE)
        missing = self.preview()
        self.assertEqual(missing["status"], "MULTIPLE_PATHS")
        self.assertIn({"prefix": [], "certificate": "DRIFT",
                       "reason": "ambient_temperature_unavailable"}, missing["rejections"])

        self.ambient(id="warm", reading="run-01", unit="degC", value="23.15",
                     standard_uncertainty="0.1", observed_at="2026-06-01T08:05:00Z")
        result = self.preview()
        self.assertEqual(result["status"], "MULTIPLE_PATHS")
        drift = next(path for path in result["paths"] if path["certificates"] == ["DRIFT"])
        step = drift["steps"][0]
        self.assertEqual(step["temperature_difference"], "3.15")
        self.assertEqual(step["correction"], "0.0315")
        self.assertEqual(drift["result"]["value"], "293.1815")
        # sqrt((0.05)^2 + (0.02)^2 + (0.01 * 0.1)^2)
        self.assertEqual(drift["result"]["standard_uncertainty"],
                         "0.0538609320379809246390078189100590459594310069830751576435940")

    def test_ambient_must_be_same_sampling_and_within_window(self):
        self.register("certificates", **DRIFT_CERTIFICATE)
        self.register("readings", id="other-run", instrument="probe", unit="degC",
                      value="20", standard_uncertainty="0.05",
                      observed_at="2026-06-01T08:00:00Z")
        # Different sampling and outside the certificate window are both unusable.
        self.ambient(id="different-sampling", reading="other-run", unit="degC", value="20",
                     standard_uncertainty="0.1", observed_at="2026-06-01T08:01:00Z")
        self.ambient(id="too-late", reading="run-01", unit="degC", value="20",
                     standard_uncertainty="0.1", observed_at="2026-06-01T08:16:00Z")
        result = self.preview()
        self.assertNotIn(["DRIFT"], [path["certificates"] for path in result["paths"]])
        self.assertIn({"prefix": [], "certificate": "DRIFT",
                       "reason": "ambient_temperature_unavailable"}, result["rejections"])

        self.ambient(id="edge", reading="run-01", unit="degC", value="20",
                     standard_uncertainty="0.1", observed_at="2026-06-01T08:15:00Z")
        paths = [path["certificates"] for path in self.preview()["paths"]]
        self.assertIn(["DRIFT"], paths)

    def test_drift_free_chains_survive_missing_ambient(self):
        self.register("certificates", **DRIFT_CERTIFICATE)
        result = self.preview()
        self.assertEqual([p["certificates"] for p in result["paths"]],
                         [["P-BENCH", "B-REF"], ["P-DIRECT"]])
        self.assertIn({"prefix": [], "certificate": "DRIFT",
                       "reason": "ambient_temperature_unavailable"}, result["rejections"])

    def test_later_ambient_new_review_does_not_rewrite_prior_proof(self):
        self.register("certificates", **DRIFT_CERTIFICATE)
        _, proof = self.call("proofs", EXAMPLE["query"])
        self.assertEqual([p["certificates"] for p in proof["assessment"]["paths"]],
                         [["P-BENCH", "B-REF"], ["P-DIRECT"]])
        self.ambient(id="warm", reading="run-01", unit="degC", value="23.15",
                     standard_uncertainty="0.1", observed_at="2026-06-01T08:05:00Z")
        # A later review now also admits the compensated drift chain.
        current = self.preview()
        self.assertEqual([p["certificates"] for p in current["paths"]],
                         [["DRIFT"], ["P-BENCH", "B-REF"], ["P-DIRECT"]])
        # The earlier proof replays unchanged at its frozen cutoff.
        status, verified = self.call(f"proofs/{proof['id']}/verify")
        self.assertEqual(status, 200)
        self.assertTrue(verified["valid"])
        self.assertTrue(verified["replay_matches"])
        self.assertEqual(self.call(f"proofs/{proof['id']}")[1], proof)

    def test_ambient_validation(self):
        self.assertEqual(self.call("ambients", {"id": "bad-dimension", "reading": "run-01",
                                                "unit": "m", "value": "1",
                                                "standard_uncertainty": "0.1",
                                                "observed_at": "2026-06-01T08:01:00Z"})[0], 400)
        self.assertEqual(self.call("ambients", {"id": "unknown-reading", "reading": "missing",
                                                "unit": "K", "value": "293.15",
                                                "standard_uncertainty": "0.1",
                                                "observed_at": "2026-06-01T08:01:00Z"})[0], 404)
        partial = {key: value for key, value in DRIFT_CERTIFICATE.items()
                   if key != "temperature_window"}
        self.assertEqual(self.call("certificates", partial)[0], 400)
        wrong_window = {**DRIFT_CERTIFICATE, "id": "bad-window",
                        "temperature_window": "15M"}
        self.assertEqual(self.call("certificates", wrong_window)[0], 400)
