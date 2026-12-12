"""Tests fresh-volume LDE PKI initialization and persistent CA ownership."""

import os
import subprocess
import unittest
import uuid


@unittest.skipUnless(os.getenv("LDE_TEST_PKI_IMAGE"), "requires the built LDE PKI image and Docker")
class LdePkiTests(unittest.TestCase):
    def docker(self, *args, check=True):
        result = subprocess.run(
            ["docker", *args], capture_output=True, text=True, timeout=90,
        )
        if check:
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result

    def setUp(self):
        self.image = os.environ["LDE_TEST_PKI_IMAGE"]
        self.name = f"lde-pki-test-{uuid.uuid4().hex}"
        self.volumes = []
        self.addCleanup(self.cleanup)
        mounts = []
        for suffix, target in [
            ("state", "/pki"), ("public", "/public"),
            ("server1", "/certificates/1"), ("server2", "/certificates/2"),
            ("server3", "/certificates/3"),
        ]:
            volume = f"{self.name}-{suffix}"
            self.docker("volume", "create", volume)
            self.volumes.append(volume)
            mounts.extend(["--mount", f"type=volume,source={volume},target={target}"])
        self.docker("run", "--name", self.name, *mounts, self.image, "init")

    def cleanup(self):
        self.docker("rm", "-f", self.name, check=False)
        for volume in self.volumes:
            self.docker("volume", "rm", volume)

    def run_pki(self, *args, check=True):
        return self.docker(
            "run", "--rm", "--volumes-from", self.name, self.image, *args, check=check,
        )

    def openssl(self, *args, check=True):
        return self.docker(
            "run", "--rm", "--volumes-from", self.name, "--entrypoint", "openssl",
            self.image, *args, check=check,
        )

    def test_fresh_ca_and_revocations_survive_reinitialization_without_seed_files(self):
        fingerprint = self.openssl(
            "x509", "-in", "/pki/ca.crt", "-noout", "-fingerprint", "-sha256",
        ).stdout
        self.run_pki("check")
        for server in (1, 2, 3):
            self.openssl("verify", "-CAfile", "/public/ca.crt", f"/certificates/{server}/server.crt")
        self.run_pki("revoke", "3")
        self.docker("start", "-a", self.name)
        self.assertEqual(self.openssl(
            "x509", "-in", "/pki/ca.crt", "-noout", "-fingerprint", "-sha256",
        ).stdout, fingerprint)
        result = self.openssl(
            "verify", "-crl_check", "-CAfile", "/public/ca.crt",
            "-CRLfile", "/pki/ca.crl.pem", "/certificates/3/server.crt", check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("certificate revoked", result.stderr)

    def test_missing_ca_certificate_cannot_silently_replace_existing_authority(self):
        key_fingerprint = self.openssl(
            "pkey", "-in", "/pki/ca.key", "-pubout",
        ).stdout
        self.docker(
            "run", "--rm", "--volumes-from", self.name, "--entrypoint", "rm",
            self.image, "/pki/ca.crt",
        )
        result = self.run_pki("init", check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Incomplete CA state", result.stderr)
        self.assertEqual(self.openssl(
            "pkey", "-in", "/pki/ca.key", "-pubout",
        ).stdout, key_fingerprint)
