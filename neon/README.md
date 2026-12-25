# NEON

Select **Themes → NEON** and sign out. The same portal form, setup, recovery and navigation are used by every theme. The 3D scene is decorative and loads independently in the introduction. On mobile it sits behind the introduction and takes no space in the form layout.

## Rebuild

From this directory run `npm ci` and `npm run build` with Node 22 or later. Commit the sources, lockfile and rebuilt assets in `../static/neon` together. The Rust image serves those files directly.

## Check

Run `node --test scripts/test_theme_selection.cjs` and `python scripts/preview_theme.py` from the repository root. Start at `/?screen=owner`, choose NEON and use `/?screen=login`. Verify immediate access to the shared form in all tones, including when the renderer is blocked. With reduced motion the scene renders on demand. With WebGL 2 unavailable the portal uses a local SVG.
