# Kaya v0.41.1 (in preparation)

## Fixes

- **Upgrades work again with `KAYA_VERSION=latest`.** An older installation with this setting in
  `.env` was refused, although About Kaya showed its version. The upgrade now reads the version
  from the running Kaya container, checks a release against its GitHub tag, and stops if it
  can't be sure. DEV builds stay on DEV, and downgrades are still refused. Your `.env` then
  names the exact version, and so does the copy saved for going back.

## Improvements

- **Clearer version details in the sidebar.** The foot of the sidebar shows the installed and
  latest versions in full. An available update still opens its release notes, and stays visible
  as an icon when the sidebar is collapsed.
