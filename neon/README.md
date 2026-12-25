# NEON

Select **Themes → NEON → Preview NEON landing page**. Escape or any sign-in button returns to the workspace during preview. After signing out those buttons open the portal's existing authentication form. Setup and recovery remain part of the original portal.

The selection is local to this browser. New corporate branding revisions still take precedence. No account data, external models, hosted fonts or third-party requests are needed by the renderer.

## Rebuild

From this directory, run `npm ci` and `npm run build` with Node 22 or later. Commit the sources, lockfile and rebuilt assets in `../static/neon` together. The Rust image serves those files directly. The shared shell stylesheet and lazy loader are in `../static/neon-theme.css` and `../static/neon-loader.js`.

## Check

Run `node --test scripts/test_theme_selection.cjs` and `python scripts/preview_theme.py` from the repository root. Start at `/?screen=owner`, choose NEON, preview, switch tabs with the arrow keys, and press Escape. Check all three tones and use `/?screen=login` to test the sign-in handoff. With reduced motion the scene renders on demand. With WebGL 2 unavailable the same controls work over a local SVG.

The 3D module loads separately from the interactive overlay. The app preserves normal sign-in if the overlay fails to load.
