import base64
import json
import unittest

import oidc_subject_probe as probe


def token(payload):
    part = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    return "header." + part + ".signature"


class SubjectTests(unittest.TestCase):
    def setUp(self):
        self.payload = {
            "repository": "miyako/4d-plugin-curl-v3", "repository_id": "353384057",
            "ref": "refs/heads/main", "event_name": "workflow_dispatch", "sha": "a" * 40,
            "aud": probe.AUDIENCE, "sub": "observed-subject",
        }
        self.env = {"GITHUB_SHA": "a" * 40}

    def test_returns_only_observed_subject(self):
        self.assertEqual(probe.subject(token(self.payload), self.env), "observed-subject")

    def test_rejects_context_or_subject_changes(self):
        for field, value in (("repository_id", "1"), ("ref", "refs/heads/other"),
                             ("sha", "b" * 40), ("aud", "wrong"), ("sub", "bad\nsubject")):
            changed = dict(self.payload, **{field: value})
            with self.assertRaises(ValueError):
                probe.subject(token(changed), self.env)


if __name__ == "__main__":
    unittest.main()
