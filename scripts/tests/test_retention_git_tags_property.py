#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Property test: retention git tag pruning only pushes remote-existing tags."""
import os
import random
import sys
import unittest
from unittest import mock

SCRIPT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import enforce_10_version_retention as ret  # noqa: E402


class GitTagPrunePropertyTest(unittest.TestCase):
    def test_random_local_remote_tags_only_delete_existing_remote_tags(self):
        rng = random.Random(20261218)
        pool = [f"v10.{m}.{p}" for m in range(0, 3) for p in range(0, 3)] + ["v10.2.9", "keep"]
        for case in range(40):
            local = set(rng.sample(pool, rng.randint(1, 8)))
            if not local:
                local = {"v10.2.9"}
            remote = set(rng.sample(pool, rng.randint(0, len(pool))))
            keep = sorted(local | remote)[-1:] or ["v10.2.9"]
            pushed_batches = []
            deleted_local = []

            def fake_run(cmd, **kwargs):
                if cmd[:2] == ["git", "tag"] and cmd[2] == "-l":
                    return subprocess_result("\n".join(sorted(local)) + "\n")
                if cmd[:3] == ["git", "ls-remote", "--tags"]:
                    return subprocess_result("".join(f"sha\trefs/tags/{t}\n" for t in sorted(remote)))
                if cmd[:4] == ["git", "push", "origin", "--delete"]:
                    pushed_batches.append(cmd[4:])
                    return subprocess_result("")
                if cmd[:3] == ["git", "tag", "-d"]:
                    deleted_local.append(cmd[3])
                    return subprocess_result("")
                raise AssertionError(f"unexpected command: {cmd}")

            with mock.patch.object(ret, "get_pinned_tags", return_value=set()), \
                    mock.patch.object(ret.subprocess, "run", side_effect=fake_run):
                ret.prune_git_tags(keep_tags=keep, dry_run=False)

            expected_delete = (local | remote) - set(keep)
            expected_remote_delete = expected_delete & remote
            pushed = {t for batch in pushed_batches for t in batch}
            self.assertEqual(pushed, expected_remote_delete, f"case={case} local={local} remote={remote} keep={keep}")
            self.assertFalse(pushed - remote, "must never push-delete a local-only tag")
            self.assertEqual(set(deleted_local), expected_delete & local, f"case={case} local deletes mismatch")


def subprocess_result(stdout="", returncode=0, stderr=""):
    from unittest import mock as _mock
    r = _mock.MagicMock()
    r.returncode = returncode
    r.stdout = stdout
    r.stderr = stderr
    return r


if __name__ == "__main__":
    unittest.main()
