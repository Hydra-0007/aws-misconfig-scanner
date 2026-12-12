from awsscan import textfmt


def test_html_is_escaped_and_placeholders_stay_literal():
    html = textfmt.to_html("Use `<BUCKET_NAME>` here. <script>alert(1)</script> **bold**")
    assert "<script>" not in html
    assert "&lt;script&gt;" in html
    assert "<code>&lt;BUCKET_NAME&gt;</code>" in html
    assert "<strong>bold</strong>" in html


def test_numbered_steps_with_nested_bullets_and_code():
    text = "1. Open the console\n   - pick the group\n2. Save\n\n```yaml\nkey: <value>\n```"
    html = textfmt.to_html(text)
    assert html.startswith("<ol><li>Open the console<ul><li>pick the group</li></ul></li><li>Save</li></ol>")
    assert '<pre class="code"><code>key: &lt;value&gt;</code></pre>' in html


def test_italics_skip_policy_wildcards():
    assert ("italic", "if in scope") in textfmt.parse_inline("only *if in scope* please")
    kinds = [kind for kind, _ in textfmt.parse_inline('Allow "s3:*" or "*" for */*')]
    assert "italic" not in kinds


def test_plain_text_drops_markdown():
    plain = textfmt.to_plain("**Bold** text\n- item with `code`\n1. step")
    assert plain == "Bold text\n- item with code\n1. step"
