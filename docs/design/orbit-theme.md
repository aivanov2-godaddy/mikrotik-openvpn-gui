# Orbit appearance preview

Orbit is the sole production appearance. The previous Default design is archived
in Git at tag `backup/default-theme-before-orbit` (commit
`51380fcefcd02b2c7a6615a33609b62c23b9fc6c`). It is no longer selectable in the
portal. Shared structural styles remain in styles.css because Orbit inherits them.
Motion preferences stay local to the browser.

## Try it locally

From the repository root, run:

```sh
python scripts/preview_theme.py --port 8767
```

Open these on the same computer:

- [Orbit sign in](http://127.0.0.1:8767/?screen=login)
- [Orbit owner console](http://127.0.0.1:8767/?screen=owner)
- [Orbit client](http://127.0.0.1:8767/?screen=client)

This loopback-only server uses labelled synthetic data and does not connect to a
router or production. Account mutations and profile downloads are unavailable.
Its toolbar switches between sample roles without credentials.

## Design and reference analysis

REA inspection of the public [Moon Phases homepage](https://jeffkoonsmoonphases.com/)
observed seven looping videos and no canvas in the captured DOM. The inspected
Next.js bundles use a shared animation-frame loop, eased scroll progress and CSS
translation, scale and rotation. No identifiable Three.js renderer was found in
the three inspected bundles; this is a bounded homepage finding, not a claim about
every route on that website.

Orbit uses original procedural WebGL graphics: a reflective sphere, orbital rings,
moving light and pointer parallax, combined with glass panels and larger typography.
No reference artwork, videos, fonts or source implementation were copied.
The same appearance covers sign in, client profiles and owner administration.
Mobile user tables become cards with visible Edit actions.

## Motion and fallback

- Orbit caps drawing at 30 frames per second, device pixel ratio at 2, total canvas area at four million pixels,
  and each axis at 4096 pixels or the lower hardware limit. Sustained slow animation
  callbacks reduce only the decorative canvas resolution while motion continues.
  These are resource limits, not GPU benchmarks.
- Motion is always enabled on landing, client and owner screens. There is no pause
  control; previous saved pause settings and device reduced-motion preferences do
  not stop decorative animation.
- The WebGL render loop stops while the document is hidden.
- Unsupported WebGL and context loss retain the CSS fallback and moving nebula.
- Animation needs no browser storage.

## Verification

The Node preference/controller tests cover migration from saved Default, invalid preferences, blocked
storage, missing WebGL, document visibility and always-on motion despite saved
pause/device preferences.
Real Chrome captures covered desktop sign in, client and owner views, tablet Stats,
mobile user cards. The previous optional-theme preview also covered Default mobile.
Current timed captures of landing, owner and client screens used reduced-motion
plus a saved paused preference: the control was absent and successive WebGL frames changed.
No page errors were captured in those scenarios. Physical mobile devices and GPU
performance have not been benchmarked. The local preview does not deploy production; releases use the normal audited image workflow.

## Clarity refinement

The planet uses smooth studio lighting, restrained metal reflections, filmic tone
mapping and correctly premultiplied transparent edges. Conditional high precision
and derivative-based edge coverage keep the sphere silhouette and thin rings
clean; resolution-based coverage remains available without the derivatives
extension. The globe stays beside its content on ultrawide viewports. Text and
SVGs use native browser resolution, and completed entrance animations remove
their transforms so text does not retain an unnecessary composited layer.

Additional controller tests cover high-DPI, hardware/pixel caps and adaptive
resolution under sustained slow callbacks. These budgets are safeguards, not
physical GPU benchmarks or a guarantee of identical rendering on every device.
