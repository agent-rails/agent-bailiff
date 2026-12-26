import copy
import json
import threading
from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest
from test_effector import CATALOG, CONFIG, NOW, clearance_for, release_for

from agent_bailiff.custodian.release import RELEASE_LIFETIME
from agent_bailiff.effector.catalog import restarted_at
from agent_bailiff.webhook.admission import (
    MAX_SKEW_SECONDS,
    RESTART_EVENTS,
    RESTART_INTERVAL_BOUNDS,
    Admission,
    MalformedReview,
    _reason_code,
    _restarted_at,
)

W = 300
IAT = NOW + 1
OP_ID = "op-restart_deployment-0"
RESTARTED_AT = "kubectl.kubernetes.io/restartedAt"
RESTART_OP = "bailiff.dev/restart-op"


def review(token=None, *, replicas=3):
    old = {
        "apiVersion": "autoscaling/v1",
        "kind": "Scale",
        "metadata": {"namespace": "staging", "name": "api", "resourceVersion": "1"},
        "spec": {"replicas": 1},
        "status": {"replicas": 1},
    }
    new = copy.deepcopy(old)
    new["spec"]["replicas"] = replicas
    return {
        "apiVersion": "admission.k8s.io/v1",
        "kind": "AdmissionReview",
        "request": {
            "uid": "uid-1",
            "kind": {"group": "autoscaling", "version": "v1", "kind": "Scale"},
            "resource": {"group": "apps", "version": "v1", "resource": "deployments"},
            "subResource": "scale",
            "operation": "UPDATE",
            "name": "api",
            "namespace": "staging",
            "userInfo": {
                "username": "bailiff:tenant-a:scale",
                "extra": {
                    "bailiff.dev/op-id": ["op-scale_deployment-3"],
                    "bailiff.dev/release": [release_for() if token is None else token],
                },
            },
            "object": new,
            "oldObject": old,
        },
    }


def webhook(*, enforce=True):
    return Admission(replace(CONFIG, skew_seconds=2), CATALOG, enforce=enforce, restart_min_interval=W)


def decide(document, *, enforce=True, now=NOW + 2):
    return webhook(enforce=enforce).review(json.dumps(document).encode(), now)["response"]


def restart_review(change=None, *, old_annotations=None, iat=IAT, op_id=OP_ID):
    arguments = {"namespace": "staging", "name": "api"}
    clearance = clearance_for("restart_deployment", arguments, op_id=op_id)
    token = release_for(clearance, now=iat)
    old = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {
            "namespace": "staging",
            "name": "api",
            "resourceVersion": "4",
            "generation": 2,
            "managedFields": [{"manager": "other"}],
        },
        "spec": {
            "replicas": 2,
            "selector": {"matchLabels": {"app": "api"}},
            "template": {
                "metadata": {"labels": {"app": "api"}, "annotations": {"existing": "keep", **(old_annotations or {})}},
                "spec": {"containers": [{"name": "api", "image": "api:v1"}]},
            },
        },
        "status": {"observedGeneration": 2},
    }
    new = copy.deepcopy(old)
    new["metadata"]["resourceVersion"] = "5"
    new["metadata"]["generation"] = 3
    new["metadata"]["managedFields"].append({"manager": "bailiff-effector"})
    new["spec"]["template"]["metadata"]["annotations"].update(
        {
            "kubectl.kubernetes.io/restartedAt": datetime.fromtimestamp(iat, UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "bailiff.dev/restart-op": op_id,
        }
    )
    document = {
        "apiVersion": "admission.k8s.io/v1",
        "kind": "AdmissionReview",
        "request": {
            "uid": "uid-restart",
            "kind": {"group": "apps", "version": "v1", "kind": "Deployment"},
            "resource": {"group": "apps", "version": "v1", "resource": "deployments"},
            "operation": "UPDATE",
            "name": "api",
            "namespace": "staging",
            "userInfo": {
                "username": "bailiff:tenant-a:restart",
                "extra": {"bailiff.dev/op-id": [op_id], "bailiff.dev/release": [token]},
            },
            "object": new,
            "oldObject": old,
        },
    }
    if change:
        change(document)
    return document


def test_exact_released_scale_is_admitted():
    assert decide(review()) == {"uid": "uid-1", "allowed": True}


def test_exact_released_restart_is_admitted():
    assert decide(restart_review()) == {"uid": "uid-restart", "allowed": True}


@pytest.mark.parametrize(
    "change",
    [
        lambda r: r["request"]["object"]["spec"]["template"]["metadata"]["annotations"].update(extra="changed"),
        lambda r: r["request"]["object"]["spec"]["template"]["spec"]["containers"][0].update(image="evil:v2"),
        lambda r: r["request"]["object"]["spec"]["template"]["metadata"]["annotations"].update(
            {"bailiff.dev/restart-op": "wrong"}
        ),
        lambda r: r["request"]["userInfo"]["extra"]["bailiff.dev/op-id"].__setitem__(0, "wrong"),
        lambda r: r["request"].update(subResource="scale"),
    ],
)
def test_restart_release_must_bind_exact_template_change(change):
    assert decide(restart_review(change))["allowed"] is False


@pytest.mark.parametrize("replicas", ["3", 3.0, True, 4])
def test_replica_type_and_digest_are_bound(replicas):
    assert decide(review(replicas=replicas))["allowed"] is False


@pytest.mark.parametrize(
    "change",
    [
        lambda r: r["request"].update(operation="CREATE"),
        lambda r: r["request"].update(subResource=""),
        lambda r: r["request"]["kind"].update(kind="Deployment"),
        lambda r: r["request"]["resource"].update(resource="pods"),
        lambda r: r["request"]["userInfo"].update(username="bailiff:tenant-b:scale"),
        lambda r: r["request"]["userInfo"]["extra"].update({"bailiff.dev/op-id": ["wrong"]}),
        lambda r: r["request"]["userInfo"]["extra"].update({"bailiff.dev/release": []}),
        lambda r: r["request"]["object"]["metadata"].update(name="other"),
        lambda r: r["request"]["object"]["status"].update(replicas=3),
    ],
)
def test_operation_and_object_are_bound(change):
    document = review()
    change(document)
    assert decide(document)["allowed"] is False


def test_audit_reports_a_deny_but_allows_the_call(caplog):
    document = review()
    document["request"]["userInfo"]["extra"]["bailiff.dev/release"] = []
    assert decide(document, enforce=False)["allowed"] is True
    event = json.loads(caplog.records[-1].message)
    assert event["event"] == "bailiff_admission_would_deny"
    assert event["reason_code"] == "release_identity_mismatch"
    assert event["request_uid"] == "uid-1"
    assert event["username"] == "bailiff:tenant-a:scale"
    assert "release" not in event


def test_enforce_denial_is_machine_actionable_without_logging_release(caplog):
    document = review()
    secret = document["request"]["userInfo"]["extra"]["bailiff.dev/release"][0]
    document["request"]["userInfo"]["extra"]["bailiff.dev/release"] = []
    assert decide(document)["allowed"] is False
    event = json.loads(caplog.records[-1].message)
    assert event["event"] == "bailiff_admission_denied"
    assert event["mode"] == "enforce"
    assert event["resource"] == "apps/v1/deployments"
    assert event["namespace"] == "staging" and event["name"] == "api"
    assert "suspend" in event["action"] and "revoke" in event["action"]
    assert secret not in caplog.text


@pytest.mark.parametrize("skew", range(MAX_SKEW_SECONDS + 1))
def test_a_skew_within_the_bound_is_accepted(skew):
    admission = Admission(replace(CONFIG, skew_seconds=skew), CATALOG, enforce=True, restart_min_interval=W)
    assert admission.enforce is True


def test_a_skew_above_the_bound_is_refused():
    with pytest.raises(ValueError, match=f"at most {MAX_SKEW_SECONDS} seconds"):
        Admission(replace(CONFIG, skew_seconds=MAX_SKEW_SECONDS + 1), CATALOG, enforce=True, restart_min_interval=W)


def test_duplicate_json_keys_are_rejected():
    with pytest.raises(MalformedReview):
        webhook().review(b'{"apiVersion":"admission.k8s.io/v1","apiVersion":"x"}', NOW)


def stamp(seconds_before_iat):
    return restarted_at(IAT - seconds_before_iat)


def denial(caplog, document, **options):
    caplog.clear()
    response = decide(document, **options)
    events = [json.loads(record.message) for record in caplog.records]
    assert len(events) <= 1
    return response["allowed"], (events[0] if events else None)


def reason(caplog, document, **options):
    allowed, event = denial(caplog, document, **options)
    assert allowed is (event is None)
    return None if event is None else event["reason_code"]


def test_the_interval_bounds_cover_a_release_lifetime_and_the_skew():
    assert RESTART_INTERVAL_BOUNDS == (RELEASE_LIFETIME + MAX_SKEW_SECONDS, 86400)


@pytest.mark.parametrize("interval", [RESTART_INTERVAL_BOUNDS[0], W, RESTART_INTERVAL_BOUNDS[1]])
def test_an_interval_within_the_bounds_is_accepted(interval):
    assert Admission(replace(CONFIG, skew_seconds=2), CATALOG, enforce=True, restart_min_interval=interval).enforce


@pytest.mark.parametrize("interval", [11, 86401, 0, True, 300.0, "300"])
def test_an_interval_outside_the_bounds_is_refused(interval):
    with pytest.raises(ValueError, match="restart_min_interval_seconds must be 12..86400"):
        Admission(replace(CONFIG, skew_seconds=2), CATALOG, enforce=True, restart_min_interval=interval)


def test_an_image_change_inside_the_window_is_an_object_change_not_a_recent_restart(caplog):
    document = restart_review(
        lambda r: r["request"]["object"]["spec"]["template"]["spec"]["containers"][0].update(image="evil:v2"),
        old_annotations={RESTARTED_AT: stamp(W - 1)},
    )
    allowed, event = denial(caplog, document)
    assert allowed is False
    assert event["event"] == "bailiff_admission_denied"
    assert event["reason_code"] == "object_change_mismatch"
    assert "bailiff_restart" not in caplog.text


def test_a_forged_release_inside_the_window_stays_invalid_release(caplog):
    def forge(document):
        token = document["request"]["userInfo"]["extra"]["bailiff.dev/release"][0]
        document["request"]["userInfo"]["extra"]["bailiff.dev/release"] = [token[:-4] + "AAAA"]

    allowed, event = denial(caplog, restart_review(forge, old_annotations={RESTARTED_AT: stamp(W - 1)}))
    assert allowed is False
    assert event["event"] == "bailiff_admission_denied"
    assert event["reason_code"] == "invalid_release"


def test_an_expired_release_inside_the_window_stays_invalid_release(caplog):
    document = restart_review(old_annotations={RESTARTED_AT: stamp(1)})
    assert reason(caplog, document, now=IAT + RELEASE_LIFETIME + MAX_SKEW_SECONDS + 1) == "invalid_release"


def iso(seconds_before_iat, *, offset=timedelta(0), microseconds=0):
    moment = datetime.fromtimestamp(IAT - seconds_before_iat, UTC) + timedelta(microseconds=microseconds)
    return moment.astimezone(timezone(offset)).isoformat()


@pytest.mark.parametrize(
    ("annotations", "expected"),
    [
        ({}, None),
        ({RESTARTED_AT: stamp(W - 1)}, "restart_too_recent"),
        ({RESTARTED_AT: stamp(W)}, None),
        ({RESTARTED_AT: stamp(W + 3600)}, None),
        ({RESTARTED_AT: iso(W, microseconds=1)}, "restart_too_recent"),
        ({RESTARTED_AT: iso(W)}, None),
        ({RESTARTED_AT: stamp(W - 1).replace("Z", ".999999999Z")}, "restart_too_recent"),
        ({RESTARTED_AT: stamp(W).replace("Z", ".000000999Z")}, None),
        ({RESTARTED_AT: stamp(W).replace("Z", ".000001Z")}, "restart_too_recent"),
        ({RESTARTED_AT: stamp(W + 1).replace("Z", ".999999999Z")}, None),
        ({RESTARTED_AT: iso(60, offset=timedelta(hours=1))}, "restart_too_recent"),
        ({RESTARTED_AT: iso(60, offset=-timedelta(hours=5, minutes=30))}, "restart_too_recent"),
        ({RESTARTED_AT: iso(W, offset=-timedelta(hours=5, minutes=30))}, None),
        ({RESTARTED_AT: stamp(0)}, "restart_too_recent"),
        ({RESTARTED_AT: stamp(-1)}, "restart_too_recent"),
        ({RESTARTED_AT: stamp(-11)}, "restart_too_recent"),
        ({RESTARTED_AT: stamp(-12)}, "restart_too_recent"),
        ({RESTARTED_AT: stamp(-13)}, "restart_annotation_invalid"),
        ({RESTARTED_AT: iso(-12, microseconds=1)}, "restart_annotation_invalid"),
        ({RESTART_OP: "op-other"}, None),
    ],
)
def test_a_restart_within_the_interval_of_the_last_one_is_refused(caplog, annotations, expected):
    assert reason(caplog, restart_review(old_annotations=annotations)) == expected


@pytest.mark.parametrize(
    ("annotations", "iat", "expected"),
    [
        ({RESTARTED_AT: restarted_at(IAT), RESTART_OP: OP_ID}, IAT, None),
        ({RESTARTED_AT: restarted_at(IAT), RESTART_OP: "op-other"}, IAT, "restart_too_recent"),
        ({RESTARTED_AT: restarted_at(IAT)}, IAT, "restart_too_recent"),
        ({RESTARTED_AT: restarted_at(IAT - W), RESTART_OP: "op-other"}, IAT, None),
    ],
)
def test_only_the_exact_same_restart_again_is_a_no_op(caplog, annotations, iat, expected):
    document = restart_review(old_annotations=annotations, iat=iat)
    assert reason(caplog, document, now=iat + 1) == expected


@pytest.mark.parametrize(
    ("annotations", "iat"),
    [
        ({RESTARTED_AT: stamp(W + 100), RESTART_OP: OP_ID}, IAT),
        ({RESTARTED_AT: "2020-01-01T00:00:00Z", RESTART_OP: OP_ID}, IAT),
        ({RESTART_OP: OP_ID}, IAT),
        ({RESTARTED_AT: stamp(1), RESTART_OP: OP_ID}, IAT),
        ({RESTARTED_AT: restarted_at(IAT), RESTART_OP: OP_ID}, IAT + 1),
    ],
)
def test_a_stored_op_id_with_another_restarted_at_is_invalid(caplog, annotations, iat):
    document = restart_review(old_annotations=annotations, iat=iat)
    assert reason(caplog, document, now=iat + 1) == "restart_annotation_invalid"


def test_a_no_op_restart_changes_nothing(caplog):
    document = restart_review(old_annotations={RESTARTED_AT: restarted_at(IAT), RESTART_OP: OP_ID})
    assert document["request"]["object"]["spec"] == document["request"]["oldObject"]["spec"]
    assert reason(caplog, document) is None


INVALID_TIMESTAMPS = [
    "2020-01-01T00:00:00",
    "2020-01-01t00:00:00Z",
    "2020-01-01T00:00:00z",
    "20201216T100000Z",
    "2026-W51-3T10:00:00Z",
    "2020-01-01 00:00:00Z",
    "2020-01-01T10Z",
    "2020-01-01T10:00Z",
    "2020-01-01T00:00:00.1234567890Z",
    "2020-01-01T00:00:00.123456789012Z",
    "2020-01-01T00:00:00.Z",
    "2020-01-01T00:00:60Z",
    "2020-01-01T00:60:00Z",
    "2020-01-01T24:00:00Z",
    "2020-13-01T00:00:00Z",
    "2020-00-01T00:00:00Z",
    "2020-01-32T00:00:00Z",
    "2020-01-00T00:00:00Z",
    "2026-02-30T00:00:00Z",
    "2025-02-29T00:00:00Z",
    "0000-01-01T00:00:00Z",
    "2020-01-01T00:00:00+24:00",
    "2020-01-01T00:00:00+00:60",
    "2020-01-01T00:00:00+00:99",
    "2020-01-01T00:00:00-00:75",
    "2020-01-01T00:00:00+99:99",
    "2020-01-01T00:00:00+0100",
    "2020-01-01T00:00:00+01",
    "2020-01-01T00:00:00+01:00Z",
    "2020-01-01T00:00:00Z+01:00",
    "٢٠٢٠-01-01T00:00:00Z",
    "２０２０-01-01T00:00:00Z",
    "\U0001d7d0\U0001d7ce\U0001d7d0\U0001d7ce-01-01T00:00:00Z",
    "2020-01-01T00:00:00Ζ",
    "",
    " 2020-01-01T00:00:00Z",
    "2020-01-01T00:00:00Z ",
    "\n2020-01-01T00:00:00Z",
    "2020-01-01T00:00:00Z\n",
    "yesterday",
    "2099-01-01T00:00:00Z",
]


@pytest.mark.parametrize("value", INVALID_TIMESTAMPS)
def test_an_unreadable_or_future_restarted_at_is_invalid(caplog, value):
    assert reason(caplog, restart_review(old_annotations={RESTARTED_AT: value})) == "restart_annotation_invalid"


@pytest.mark.parametrize("value", INVALID_TIMESTAMPS[:-1] + [None, 1765880000, 1.5, True, ["x"], {}])
def test_restarted_at_is_strict(value):
    with pytest.raises(MalformedReview, match="^restart_annotation_invalid$"):
        _restarted_at(value)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("2020-01-01T00:00:00Z", datetime(2020, 1, 1, tzinfo=UTC)),
        ("2020-01-01T01:00:00+01:00", datetime(2020, 1, 1, tzinfo=UTC)),
        ("2019-12-31T18:30:00-05:30", datetime(2020, 1, 1, tzinfo=UTC)),
        ("2020-01-01T23:59:00+23:59", datetime(2020, 1, 1, tzinfo=UTC)),
        ("2020-01-01T00:00:00-00:00", datetime(2020, 1, 1, tzinfo=UTC)),
        ("2020-01-01T00:00:00+00:00", datetime(2020, 1, 1, tzinfo=UTC)),
        ("2020-01-01T00:00:00.1Z", datetime(2020, 1, 1, microsecond=100000, tzinfo=UTC)),
        ("2020-01-01T00:00:00.123456Z", datetime(2020, 1, 1, microsecond=123456, tzinfo=UTC)),
        ("2020-01-01T00:00:00.1234567Z", datetime(2020, 1, 1, microsecond=123456, tzinfo=UTC)),
        ("2020-01-01T00:00:00.123456789Z", datetime(2020, 1, 1, microsecond=123456, tzinfo=UTC)),
        ("2020-01-01T00:00:00.999999999Z", datetime(2020, 1, 1, microsecond=999999, tzinfo=UTC)),
        ("2020-01-01T01:00:00.000000001+01:00", datetime(2020, 1, 1, tzinfo=UTC)),
        ("2024-02-29T00:00:00Z", datetime(2024, 2, 29, tzinfo=UTC)),
    ],
)
def test_a_well_formed_restarted_at_is_read_exactly(caplog, value, expected):
    assert _restarted_at(value) == expected
    assert reason(caplog, restart_review(old_annotations={RESTARTED_AT: value})) is None


@pytest.mark.parametrize("code", ["restart_too_recent", "restart_annotation_invalid"])
def test_the_restart_reasons_keep_their_own_code(code):
    assert _reason_code(code) == code
    for fragment in ("object", "change", "identity", "extra", "op-id"):
        assert fragment not in code
    assert not code.startswith(("release_", "clearance_"))


@pytest.mark.parametrize(
    ("value", "code", "enforce_event", "audit_event", "actions"),
    [
        (
            stamp(1),
            "restart_too_recent",
            "bailiff_restart_too_recent",
            "bailiff_restart_would_be_too_recent",
            ("no incident",),
        ),
        (
            "yesterday",
            "restart_annotation_invalid",
            "bailiff_restart_annotation_invalid",
            "bailiff_restart_annotation_would_be_invalid",
            (
                "managedFields",
                "another writer, correct it",
                "possibly released twice; check custodian release records and restore history",
                "then issue a new operation",
            ),
        ),
    ],
)
def test_a_restart_refusal_has_its_own_event_and_action(caplog, value, code, enforce_event, audit_event, actions):
    document = restart_review(old_annotations={RESTARTED_AT: value})
    for enforce, name in ((True, enforce_event), (False, audit_event)):
        allowed, event = denial(caplog, document, enforce=enforce)
        assert allowed is not enforce
        assert event["event"] == name
        assert event["reason_code"] == code
        assert event["mode"] == ("enforce" if enforce else "audit")
        for action in actions:
            assert action in event["action"]
        assert "revoke the effector token, and" not in event["action"]


def test_the_release_webhook_doc_gives_each_restart_action():
    text = (Path(__file__).resolve().parent.parent / "docs/RELEASE_WEBHOOK.md").read_text()
    for enforce_event, audit_event, action in RESTART_EVENTS.values():
        assert f"| `{enforce_event}` | `{audit_event}` | {action} |" in text


def test_the_release_webhook_doc_says_a_fraction_is_truncated_to_microseconds():
    text = (Path(__file__).resolve().parent.parent / "docs/RELEASE_WEBHOOK.md").read_text()
    assert "A fraction is truncated to microseconds, not rounded" in text
    assert _restarted_at("2020-01-01T00:00:00.999999999Z") == datetime(2020, 1, 1, microsecond=999999, tzinfo=UTC)


def test_a_too_recent_restart_is_refused_with_the_fixed_message():
    response = decide(restart_review(old_annotations={RESTARTED_AT: stamp(1)}))
    assert response["status"] == {"code": 403, "message": "released operation required"}


def test_a_dry_run_restart_inside_the_window_is_judged_the_same(caplog):
    document = restart_review(lambda r: r["request"].update(dryRun=True), old_annotations={RESTARTED_AT: stamp(1)})
    assert reason(caplog, document) == "restart_too_recent"


def test_reviews_on_one_admission_from_many_threads_match_the_sequential_results():
    documents = [
        restart_review(),
        restart_review(old_annotations={RESTARTED_AT: stamp(1)}),
        restart_review(old_annotations={RESTARTED_AT: "yesterday"}),
        restart_review(old_annotations={RESTARTED_AT: stamp(W)}),
        restart_review(old_annotations={RESTARTED_AT: restarted_at(IAT), RESTART_OP: OP_ID}),
        review(),
    ]
    bodies = [json.dumps(document).encode() for document in documents]
    shared = webhook()
    expected = [shared.review(body, NOW + 2) for body in bodies]
    assert [response["response"]["allowed"] for response in expected] == [True, False, False, True, True, True]
    results = [[] for _ in range(16)]
    start = threading.Barrier(16)

    def run(index):
        start.wait()
        for _ in range(25):
            results[index].append([shared.review(body, NOW + 2) for body in bodies])

    threads = [threading.Thread(target=run, args=(index,)) for index in range(16)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert all(rounds == [expected] * 25 for rounds in results)
