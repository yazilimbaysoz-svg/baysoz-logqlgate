from baysoz_logqlgate.parser import ParseError, parse_duration_seconds, parse_logql


def test_parse_simple_log_query():
    q = parse_logql('{app="api"} |= "error"')
    assert q.kind == "log"
    assert len(q.selectors) == 1
    assert q.selectors[0].matchers[0].label == "app"
    assert q.selectors[0].matchers[0].op == "="
    assert q.pipelines[0].kind == "line_filter"
    assert q.pipelines[0].op == "|="


def test_parse_metric_rate():
    q = parse_logql('sum by (job) (rate({job="api", env="prod"} |= "timeout" [5m]))')
    assert q.kind == "metric"
    assert q.has_range is True
    assert q.range_duration_seconds == 300
    assert "sum" in q.aggregations
    assert "rate" in q.aggregations
    assert "job" in q.group_labels


def test_parse_unwrap_duration():
    q = parse_logql('quantile_over_time(0.95, {app="web"} | unwrap duration(response_time) [10m])')
    assert q.kind == "metric"
    assert q.unwrap_expr == "duration(response_time)"
    assert "quantile_over_time" in q.aggregations


def test_parse_label_filter_and_parser():
    q = parse_logql('{job="svc"} | json | status >= 500')
    assert q.kind == "log"
    assert any(p.kind == "parser" and p.op == "json" for p in q.pipelines)
    assert any(p.kind == "label_filter" for p in q.pipelines)


def test_parse_regex_selector():
    q = parse_logql('{app=~"api.*", env!="dev"} !~ "health"')
    assert q.selectors[0].matchers[0].op == "=~"
    assert q.selectors[0].matchers[1].op == "!="
    assert q.pipelines[0].op == "!~"


def test_parse_bytes_rate():
    q = parse_logql('bytes_rate({namespace="prod"}[1h])')
    assert q.kind == "metric"
    assert q.range_duration_seconds == 3600


def test_parse_duration_units():
    assert parse_duration_seconds("500ms") == 0.5
    assert parse_duration_seconds("1h30m") == 5400
    assert parse_duration_seconds("1d") == 86400


def test_parse_error_empty():
    try:
        parse_logql("   ")
    except ParseError as e:
        assert "empty" in str(e)
    else:
        raise AssertionError("expected ParseError")


def test_parse_error_unterminated():
    try:
        parse_logql('{app="api}')
    except ParseError:
        pass
    else:
        raise AssertionError("expected ParseError")


def test_parse_offset():
    q = parse_logql('rate({app="api"}[5m] offset 1h)')
    assert q.offset_seconds == 3600
