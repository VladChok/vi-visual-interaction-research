// UA-2a Local Identity Gate — public API. See README.md.

export { createIdentityGate, GATE_REASONS } from './gate.mjs';
export { compileRoutes, ROUTES_SCHEMA } from './routes.mjs';
export { createMemoryPermissionStore } from './permissionSnapshot.mjs';
export { accessSessionVerifier, INJECTED_BOUNDARY, PRODUCTION_BOUNDARY, SESSION_COOKIE } from './sessionBoundary.mjs';
