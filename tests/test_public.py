"""Public contract tests for log decoding and threshold scripts."""

from __future__ import annotations

from zeeklog import encode_value, parse_log, parse_script, run_script

HEADER = (
    "#separator \\x09\n"
    "#set_separator\t,\n"
    "#empty_field\t(empty)\n"
    "#unset_field\t-\n"
    "#path\tconn\n"
    "#fields\tts\tuid\tid.orig_h\tservice\tduration\torig_bytes\ttags\tseen\n"
    "#types\ttime\tstring\taddr\tstring\tinterval\tcount\tset[string]\tbool\n"
)


def row(
    ts="1.000000",
    uid="CH1",
    src="10.0.0.1",
    service="http",
    duration="0.500000",
    size="120",
    tags="-",
    seen="T",
):
    return "\t".join([ts, uid, src, service, duration, size, tags, seen]) + "\n"


def test_header_separator_is_unescaped_before_splitting() -> None:
    log = parse_log(HEADER + row())
    assert log.schema.separator == "\t"
    assert len(log.records) == 1
    assert log.records[0]["service"] == "http"


def test_set_items_are_split_then_unescaped() -> None:
    log = parse_log(HEADER + row(tags="a\\x2cb,ssl"))
    assert log.records[0]["tags"] == ("a,b", "ssl")


def test_interval_cells_keep_their_fraction() -> None:
    record = parse_log(HEADER + row()).records[0]
    assert record["seen"] is True
    assert record["duration"] == 0.5
    assert isinstance(record["duration"], float)


def test_window_bounds_are_closed_on_both_ends() -> None:
    script = parse_script('when service == "http" -> notice "pair" within 5.0 count 2')
    log = parse_log(HEADER + row(ts="0.000000", uid="CH1") + row(ts="5.000000", uid="CH2"))
    alerts = run_script(log, script)
    assert [(alert.rule, alert.ts, alert.count) for alert in alerts] == [("pair", 5.0, 2)]


def test_suppression_is_tracked_per_key() -> None:
    script = parse_script(
        'when service == "http" -> notice "noisy" within 10.0 count 2 per id.orig_h'
    )
    text = (
        row(ts="1.000000", uid="A1", src="10.0.0.1")
        + row(ts="2.000000", uid="A2", src="10.0.0.1")
        + row(ts="3.000000", uid="A3", src="10.0.0.1")
        + row(ts="4.000000", uid="A4", src="10.0.0.1")
        + row(ts="5.000000", uid="B1", src="10.0.0.2")
        + row(ts="6.000000", uid="B2", src="10.0.0.2")
    )
    alerts = run_script(parse_log(HEADER + text), script)
    assert [(alert.key, alert.ts) for alert in alerts] == [
        ("10.0.0.1", 2.0),
        ("10.0.0.2", 6.0),
    ]
    assert encode_value(0.5, "interval", parse_log(HEADER).schema) == "0.500000"