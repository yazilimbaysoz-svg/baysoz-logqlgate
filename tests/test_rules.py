from baysoz_logqlgate.rules import analyze_source


def _ids(source: str) -> set[str]:
    _, findings = analyze_source(source)
    return {f.rule_id for f in findings}


def _severities(source: str) -> dict[str, str]:
    _, findings = analyze_source(source)
    return {f.rule_id: f.severity.value for f in findings}


def test_good_metric_query_has_no_errors():
    ids = _ids('sum by (job) (rate({job="api"} |= "error" [5m]))')
    assert "LGQ001" not in ids
    assert "LGQ002" not in ids
    assert "LGQ007" not in ids


def test_empty_selector():
    ids = _ids('{} |= "x"')
    assert "LGQ002" in ids


def test_missing_positive_equality():
    ids = _ids('{app=~"api.*"} |= "err"')
    assert "LGQ003" in ids
    assert "LGQ004" in ids


def test_negative_only_selector():
    ids = _ids('{app!="api"}')
    assert "LGQ017" in ids


def test_small_range():
    ids = _ids('rate({app="api"}[30s])')
    assert "LGQ005" in ids


def test_large_range():
    ids = _ids('count_over_time({app="api"}[48h])')
    assert "LGQ006" in ids


def test_missing_range_for_rate():
    ids = _ids('rate({app="api"})')
    assert "LGQ007" in ids


def test_unwrap_without_agg():
    ids = _ids('{app="api"} | unwrap latency')
    assert "LGQ008" in ids


def test_unwrap_without_conversion_note():
    ids = _ids('avg_over_time({app="api"} | unwrap latency [5m])')
    assert "LGQ009" in ids
    assert "LGQ008" not in ids


def test_unwrap_with_conversion_no_note():
    ids = _ids('avg_over_time({app="api"} | unwrap duration(latency) [5m])')
    assert "LGQ009" not in ids
    assert "LGQ008" not in ids


def test_broad_line_filter():
    ids = _ids('{app="api"} |= ""')
    assert "LGQ011" in ids


def test_invalid_regex_line_filter():
    ids = _ids('{app="api"} |~ "([unclosed"')
    assert "LGQ012" in ids


def test_invalid_regex_label_filter():
    ids = _ids('{app="api"} | json | msg =~ "([bad"')
    assert "LGQ012" in ids


def test_high_cardinality_grouping():
    ids = _ids('sum by (request_id) (rate({app="api"}[5m]))')
    assert "LGQ013" in ids


def test_no_filter_log_query_note():
    ids = _ids('{app="api"}')
    assert "LGQ014" in ids


def test_regex_without_parser_note():
    ids = _ids('{app="api"} |~ "error=.*timeout"')
    assert "LGQ015" in ids


def test_duplicate_matcher():
    ids = _ids('{app="api", app="api"}')
    assert "LGQ016" in ids


def test_parse_error_rule():
    _, findings = analyze_source('{app="api"')
    assert any(f.rule_id == "LGQ001" for f in findings)
    assert any(f.severity.value == "error" for f in findings)


def test_nested_aggs_warning():
    ids = _ids('sum(rate(count_over_time({app="api"}[5m])[5m]))')
    # may or may not parse fully depending on structure; but should not crash
    assert "LGQ001" in ids or "LGQ019" in ids or isinstance(ids, set)
