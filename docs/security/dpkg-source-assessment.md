# CVE-2026-91094 runtime component assessment

The scanner reports `dpkg 1.21.23` in the Debian 12.15 portal image. The binary
package remains at that version; this assessment does not claim a package fix
or an image with zero raw findings.

[Debian's tracker](https://security-tracker.debian.org/tracker/CVE-2026-91094)
describes source-package extraction involving a malicious quilt `.pc` directory
and patch restoration. Bookworm is still listed as vulnerable with its fix
postponed. The upstream fixes affect
[`Dpkg/Source/Package/V2.pm`](https://github.com/guillemj/dpkg/commit/2a31760bc2a968878700476c1de5b8ea7809e460)
and [`Dpkg/Source/Package/V3/Quilt.pm`](https://github.com/guillemj/dpkg/commit/50fb8e7fe20cee0d5b14000c32ca8c31f3bf0574).

The runtime scanner inventory contains neither `dpkg-dev` nor `libdpkg-perl`.
Debian places the source CLI in
[`dpkg-dev`](https://packages.debian.org/bookworm/all/dpkg-dev/filelist) and the
affected implementation in
[`libdpkg-perl`](https://packages.debian.org/bookworm/all/libdpkg-perl/filelist).
The build-stage development tools are separate from the final image, which
copies the compiled portal executable rather than the builder filesystem.

The narrowly scoped `not_affected` assessment requires all of these conditions:

- The vulnerability, runtime package version and Debian release match exactly.
- The image policy rejects either development package, even without a finding.
- The final image build and actual-entrypoint smoke reject `dpkg-source` on
  `PATH`, `/usr/bin/dpkg-source`, and the entire `/usr/share/perl5/Dpkg` tree.
  File checks reject both existing paths and dangling symlinks.
- The smoke result binds the absent-component check to the exact image config.
- Unfiltered scanner findings remain retained, and unrelated findings still
  block publication. This assessment expires on 2027-01-12.

Absence of the affected implementation is the basis for this assessment.
Nonroot execution and the absence of an archive-upload feature are additional
boundaries, not substitutes for that proof. A failed absence check, changed
package/OS version or reintroduced component requires fresh review.
