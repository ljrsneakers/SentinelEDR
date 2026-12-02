// Respect the user's OS "reduce motion" accessibility setting for JS-driven
// animation. CSS animations already honor `prefers-reduced-motion` via media
// queries, but a programmatic smooth scroll (scrollIntoView({behavior:'smooth'}))
// bypasses CSS entirely, so it must consult the preference itself — otherwise a
// user who asked the system to minimize motion still gets an animated scroll. The
// lookup is guarded for non-browser / no-matchMedia environments (SSR, jsdom):
// when the preference cannot be read we assume motion is fine (the pre-existing
// default), so behavior matches a fresh browser. Pure and side-effect-free —
// unit-tested.

// True when the user has asked the OS to minimize non-essential motion.
export function prefersReducedMotion(): boolean {
  // `matchMedia` is absent under SSR and unimplemented in jsdom; treat a missing
  // implementation as "no preference expressed" so the default stays animated.
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return false
  return window.matchMedia('(prefers-reduced-motion: reduce)').matches
}

// The ScrollBehavior to hand scrollIntoView/scrollTo: an instant jump when the
// user prefers reduced motion, an animated 'smooth' scroll otherwise.
export function scrollBehavior(): ScrollBehavior {
  return prefersReducedMotion() ? 'auto' : 'smooth'
}
