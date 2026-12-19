"""Tests for the ledger scrubber."""

from guardrail_cascade.scrub import scrub, scrub_text


def test_masks_email():
    assert scrub_text("reach me at john.doe@example.com now") == "reach me at [EMAIL] now"


def test_masks_phone_ssn_and_card():
    assert "[PHONE]" in scrub_text("call 555-123-4567")
    assert "[SSN]" in scrub_text("ssn 123-45-6789")
    assert "[CARD]" in scrub_text("card 4111-1111-1111-1111")


def test_masks_secret_shapes():
    assert scrub_text("key AKIAIOSFODNN7EXAMPLE") == "key [SECRET]"
    assert scrub_text("token " + "ghp_" + "a" * 36) == "token [SECRET]"
    assert scrub_text("-----BEGIN RSA PRIVATE KEY-----") == "[SECRET]"


def test_masks_jwt_stripe_and_aws_secret_key():
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r"
    assert scrub_text("bearer " + jwt) == "bearer [SECRET]"
    assert scrub_text("sk_live_4eC39HqLyjWDarjt") == "[SECRET]"
    # The name that introduces the key stays, because it is the only reason the
    # 40 characters after it are readable as a key at all.
    masked = scrub_text("aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
    assert masked == "aws_secret_access_key = [SECRET]"


def test_masks_anthropic_api_key():
    assert scrub_text("key sk-ant-api03-" + "a" * 24) == "key [SECRET]"


def test_masks_github_fine_grained_pat():
    token = "github_pat_" + "b" * 22 + "_" + "c" * 59
    assert scrub_text("token " + token) == "token [SECRET]"


def test_masks_slack_token():
    token = "xoxb-123456789012-1234567890123-" + "a" * 24
    assert scrub_text("webhook " + token) == "webhook [SECRET]"


def test_leaves_a_lone_base64_blob_alone():
    # Forty base64 characters with no key name beside them are as likely to be a
    # hash or an id, and the log is more useful with them in it.
    text = "digest YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXphYmNkZWY="
    assert scrub_text(text) == text


def test_leaves_a_persons_name_alone():
    # The scrubber matches shapes, and a name has none. Worth pinning so the
    # documented limit and the code do not drift apart.
    text = "the account holder is Jane Doe"
    assert scrub_text(text) == text


def test_leaves_clean_text_untouched():
    text = "the quarterly report is ready for review"
    assert scrub_text(text) == text


def test_scrub_walks_nested_structures():
    value = {
        "reason": "found a@b.com",
        "detail": {"note": "key AKIAIOSFODNN7EXAMPLE", "labels": ["EMAIL"]},
        "items": ["ping 555-123-4567", "clean"],
    }
    scrubbed = scrub(value)
    assert scrubbed["reason"] == "found [EMAIL]"
    assert scrubbed["detail"]["note"] == "key [SECRET]"
    assert scrubbed["detail"]["labels"] == ["EMAIL"]  # a label is not a raw value
    assert scrubbed["items"] == ["ping [PHONE]", "clean"]


def test_scrub_walks_tuples_and_keeps_the_type():
    scrubbed = scrub(("mail a@b.com", "clean", {"note": "key AKIAIOSFODNN7EXAMPLE"}))
    assert isinstance(scrubbed, tuple)
    assert scrubbed == ("mail [EMAIL]", "clean", {"note": "key [SECRET]"})


def test_scrub_leaves_non_strings_intact():
    value = {"count": 3, "rate": 0.5, "ok": True, "missing": None}
    assert scrub(value) == value


def test_masks_a_secret_hidden_by_a_zero_width_space():
    # A zero-width space wedged into the key breaks the literal pattern, the
    # same evasion SecretGuard folds away before it blocks. The scrubber is the
    # last line once a value has reached a ledger field, so it has to fold too.
    assert scrub_text("key AKIA\u200bIOSFODNN7EXAMPLE") == "key [SECRET]"


def test_masks_a_secret_hidden_by_a_fullwidth_prefix():
    # Fullwidth AKIA folds back to ASCII under NFKC before matching.
    assert scrub_text("key \uff21\uff2b\uff29\uff21IOSFODNN7EXAMPLE") == "key [SECRET]"


def test_masks_an_aws_secret_key_hidden_by_a_zero_width_space():
    # The 40-char value carries no prefix of its own, so a zero-width space in
    # it drops it past the as-written pass; folding restores the run, and the
    # introducing name is kept just as it is on the clean value.
    masked = scrub_text("aws_secret_access_key = wJalrXUtnFEMI/K7MDENG\u200b/bPxRfiCYEXAMPLEKEY")
    assert masked == "aws_secret_access_key = [SECRET]"


def test_non_ascii_text_without_a_secret_is_logged_as_written():
    # Folding is only a lens for detection. A message that hides no shape is
    # stored verbatim, not normalized to ASCII, so the log keeps what was seen.
    text = "the quarterly report is ready \uff01"
    assert scrub_text(text) == text


def test_an_invisible_character_in_clean_text_is_kept():
    text = "the\u200b quarterly report is ready"
    assert scrub_text(text) == text
