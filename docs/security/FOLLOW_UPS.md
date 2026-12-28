# Security follow-ups

Open items that Kaya's code cannot close alone. Reviewed 28 December 2026.

## Release security evidence (NOT MET / DEFERRED)

About Kaya cannot collect GitHub Actions security reports by itself. GitHub
requires a signed-in account to download workflow artifacts, releases carry no
security manifest, and CI scans its own build rather than the published image.

Release workflow work required:

1. Scan the image that was published, by digest, after it is pushed.
2. Attach a manifest to the GitHub release: version, source commit, image
   digest, configuration digest, scan time, scanner version and findings.
3. Give only that job permission to write release assets.
4. Let Kaya fetch the manifest anonymously for its own version, with the
   existing fixed-host, size and redirect limits, and reject any manifest whose
   commit does not match the running build.

Done when a published release shows matching evidence without administrator
files, and a mismatched manifest is rejected by a test.

## Pillow CVE-2026-137940

- **Reachable:** no. The flaw is in `ImageMath` division and modulo, which Kaya
  and its libraries never load. Photo uploads are also limited to the decoder
  for their validated type, so TIFF files are not parsed.
- **Plan:** no fixed release exists; 13.0.0 is the latest. Pillow is not pinned,
  so rebuild the image when a fixed release appears, then confirm that
  `pip-audit` passes. Do not suppress the finding. Do not use `ImageMath` before
  then.

## guacd 1.6.0 on Alpine 3.18

- **Reachable:** yes, when RDP or VNC is used. guacd parses traffic from remote
  hosts with FreeRDP 2.11.7, LibVNCClient and OpenSSL 1.1.1u and 3.1.8, which no
  longer receive Alpine 3.18 fixes. A malicious or compromised remote host is
  the realistic source. guacd publishes no host port and runs as an unprivileged
  user, but other containers on the Kaya network can reach it.
- **Scanner result:** Trivy reports no vulnerabilities because Alpine 3.18 no
  longer receives advisories. Treat this as unknown, not clean.
- **No upstream fix:** the upstream `latest` image and main branch also use
  Alpine 3.18, because the FreeRDP 2 build needs its OpenSSL 1.1 package.
- **Until then:** connect only to trusted hosts, and stop the `guacd` service
  where RDP and VNC are not used.
- **Plan:** prefer an official image if upstream publishes one on a supported
  base. Otherwise trial a build of the 1.6.0 source on a supported Alpine
  release with FreeRDP 3, pinned by digest and scanned in CI. Upstream calls
  FreeRDP 3 support experimental, and Kaya's RDP certificate pins use the
  FreeRDP 2 format, so retest pinning, NLA, RDP and VNC first. This needs owner
  approval because Kaya would then publish and maintain the image.

## gosu in the PostgreSQL image

All 66 findings are in the Go code built into `gosu` 1.20, which only switches
user when the container starts. Fixes need a rebuilt upstream image. Move to
the next `postgres:16.x` image that contains one.
