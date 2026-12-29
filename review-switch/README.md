# Kaya rocker switch acceptance

The legacy checked thumb started 37 px from the left on a 42 px track. The 21 px legacy offset and 16 px Tailwind translation both applied. The shared switch now uses one geometry for native checkboxes and ARIA switch buttons. Its 42 × 24 px pill encloses an 18 px thumb with a 3 px inset at the resting end in both states.

| Theme | Desktop Uptime | Mobile Uptime | Dashboard and Security Centre |
| --- | --- | --- | --- |
| Command | [Before](before-dark-1280-network-monitor.png) · [After](after-dark-1280-network-monitor.png) | [Before](before-dark-390-network-monitor.png) · [After](after-dark-390-network-monitor.png) | [Comparison](dark-comparison.png) |
| Light Ops | [Before](before-light-1280-network-monitor.png) · [After](after-light-1280-network-monitor.png) | [Before](before-light-390-network-monitor.png) · [After](after-light-390-network-monitor.png) | [Comparison](light-comparison.png) |

## Validation

Authenticated Chromium sessions used a disposable SQLite database and synthetic administrator. The journey started at login and opened Dashboard, Site Administration and Security Centre through their links. Computed track and thumb geometry was checked in both themes at 1920 × 1080, 1280 × 800 and 390 × 844 on Dashboard widget management, Security Centre, Uptime including Wallboard controls, Network Traffic settings, DNS Manager, VLAN/IP Manager and Remote Manager. A second fixture covered device tracking on a managed IP. The Add IP and Uptime detail forms retained their ordinary threshold checkboxes. Repository search also found the standalone Remote Manager settings template, for which no current route references the template. Its rocker class shares the same styling.

Verified checked, unchecked and disabled appearances. The Dashboard widget switch accepted keyboard input and persisted its setting after reload. The automated browser fixture also checked keyboard focus, reduced motion and native checkbox appearance. The browser matrix used Chromium at desktop and mobile viewport sizes. Firefox, Safari and physical mobile devices were outside the matrix.

- `node tests/rocker-switch.browser.cjs` passed.
- CSS, navigation and onboarding regression tests passed, with 22 tests total.
- Two consecutive Tailwind compilations produced byte-identical CSS.
- Git whitespace checks passed for the changed files.
- User guides require no change because settings, routes and workflows are the same.
