"""Evaluate every admissible calibration route with an explicit search budget."""

from collections import defaultdict

from . import metrology
from .catalog import duration, fields, identifier, instant, moment, seconds
from .trust import SearchBudget, Trust, within


CANONICAL_UNITS = {"length": "m", "temperature": "K", "pressure": "Pa"}


def request(payload):
    fields(payload, "reading", "target", "acceptor", "at")
    return {
        "reading": identifier(payload["reading"]),
        "target": identifier(payload["target"]),
        "acceptor": identifier(payload["acceptor"]),
        "at": moment(payload["at"]),
    }


def instrument_range(instrument):
    return metrology.bounds(instrument, instrument["unit"])


def ambient_observation(snapshot, reading, certificate, at):
    """Select the same-sampling ambient observation a certificate may use.

    Only observations registered for the query's reading (the same sampling)
    that were themselves observed by the assessment instant and lie within the
    certificate's declared time window are candidates. The closest in time wins,
    with the identifier breaking ties so replay stays deterministic.
    """
    window = duration(certificate["temperature_window"])
    observed_at = instant(reading["observed_at"])
    best = None
    for record in snapshot.records["ambients"].values():
        if record["reading"] != reading["id"] or record["observed_at"] > at:
            continue
        offset = abs(seconds(instant(record["observed_at"]) - observed_at))
        if offset > window:
            continue
        rank = (offset, record["id"])
        if best is None or rank < best[0]:
            best = (rank, record)
    return best[1] if best is not None else None


def evaluate(snapshot, query):
    reading = snapshot.get("readings", query["reading"])
    source = snapshot.get("instruments", reading["instrument"])
    target = snapshot.get("instruments", query["target"])
    snapshot.get("labs", query["acceptor"])

    dimension = metrology.unit(source["unit"]).dimension
    observed = metrology.from_reading(reading)
    result = {
        "cutoff": snapshot.cutoff,
        "request": query,
        "observed_at": reading["observed_at"],
        "canonical_unit": CANONICAL_UNITS[dimension],
        "observed": observed.evidence(),
        "paths": [],
        "rejections": [],
    }
    reason = None
    if reading["observed_at"] > query["at"]:
        reason = "reading_not_yet_observed"
    elif metrology.unit(target["unit"]).dimension != dimension:
        reason = "target_dimension_mismatch"
    elif not instrument_range(source).covers(observed.envelope):
        reason = "source_range_exceeded"
    if reason:
        result.update(status="NO_EVIDENCE", reason=reason)
        return result

    edges = defaultdict(list)
    for certificate in snapshot.records["certificates"].values():
        edges[certificate["source"]].append(certificate)

    budget = SearchBudget()
    trust = Trust(snapshot, query["acceptor"], dimension, query["at"], budget)
    candidates = result["paths"]
    rejections = result["rejections"]
    pending = [(source["id"], frozenset({source["id"]}), observed, ())]
    while pending:
        node, visited, signal, steps = pending.pop()
        budget.visit()
        if node == target["id"]:
            candidates.append({
                "certificates": [step["certificate"] for step in steps],
                "steps": list(steps),
                "result": signal.evidence(),
            })
            continue
        for certificate in edges[node]:
            budget.visit()
            key, destination = certificate["id"], certificate["target"]
            if destination in visited:
                continue
            revocations = trust.revocation_ids("certificates", key)
            rights = trust.recognition_paths(certificate["issuer"])
            ambient = None
            ambient_signal = None
            reason = None
            if revocations:
                reason = "certificate_revoked"
            elif not within(certificate, query["at"]):
                reason = "certificate_outside_validity"
            elif not rights:
                reason = "issuer_not_recognized"
            elif not metrology.bounds(certificate, certificate["input_unit"]).covers(signal.envelope):
                reason = "certificate_range_exceeded"
            elif metrology.drifts(certificate):
                ambient = ambient_observation(snapshot, reading, certificate, query["at"])
                if ambient is None:
                    reason = "ambient_temperature_unavailable"
                else:
                    ambient_signal = metrology.temperature(ambient)
            if reason is None:
                output = metrology.apply_certificate(signal, certificate, ambient_signal)
                if not instrument_range(snapshot.get("instruments", destination)).covers(output.envelope):
                    reason = "destination_range_exceeded"
            if reason:
                item = {
                    "prefix": [step["certificate"] for step in steps],
                    "certificate": key,
                    "reason": reason,
                }
                if revocations:
                    item["revocations"] = revocations
                rejections.append(item)
                continue
            budget.visit(len(rights))
            step = {
                "certificate": key,
                "issuer": certificate["issuer"],
                "recognition_paths": [list(path) for path in rights],
                "input": signal.evidence(),
                "output": output.evidence(),
            }
            if ambient is not None:
                step["ambient"] = {
                    "id": ambient["id"],
                    "observed_at": ambient["observed_at"],
                    "value": metrology.shown(ambient_signal.value),
                    "standard_uncertainty": metrology.shown(ambient_signal.standard),
                }
                step["temperature_difference"] = metrology.shown(
                    metrology.temperature_difference(certificate, ambient_signal))
                step["correction"] = metrology.shown(
                    metrology.correction(certificate, ambient_signal))
            pending.append((destination, visited | {destination}, output, (*steps, step)))

    candidates.sort(key=lambda item: item["certificates"])
    rejections.sort(key=lambda item: (item["prefix"], item["certificate"]))
    if not candidates:
        result.update(status="NO_EVIDENCE", reason="no_admissible_path")
    elif len(candidates) == 1:
        result.update(status="UNIQUE_PATH")
    else:
        result.update(status="MULTIPLE_PATHS")
    return result
