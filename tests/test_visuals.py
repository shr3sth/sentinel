from sentinel.visuals import ASCII_BANNERS, PALETTE, icon, state_banner


def test_state_banners_are_distinct_readable_and_match_severity_palette():
    expected = {"critical", "high", "medium", "low", "informational", "healthy", "investigation", "report", "monitoring"}
    assert set(ASCII_BANNERS) == expected
    for severity in ("critical", "high", "medium", "low"):
        assert ASCII_BANNERS[severity]["color"] == PALETTE[severity]
        markup = state_banner(severity)
        assert "<pre class=\"banner-art\"" in markup
        assert ASCII_BANNERS[severity]["heading"] in markup


def test_inline_icons_are_local_svg_and_banner_text_is_escaped():
    assert icon("alerts").startswith('<svg class="sentinel-icon"')
    assert PALETTE["cyan"] in icon("radar")
    markup = state_banner("informational", "<script>unsafe</script>")
    assert "&lt;script&gt;unsafe&lt;/script&gt;" in markup
    assert "<script>" not in markup
