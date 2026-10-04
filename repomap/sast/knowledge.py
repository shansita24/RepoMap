"""Short, repository-independent notes on how common frameworks express security controls — security
knowledge, kept apart from repository facts and from anything about the benchmarks."""

STATIC_KNOWLEDGE = {
    "express": "Authentication is usually a middleware in the route array (app.get('/x', auth, handler)) or app.use(auth) "
               "BEFORE the routes; routes registered above an app.use(auth) line are unprotected. Routers mounted with "
               "app.use('/prefix', router) inherit middleware of the mount. req.user / res.locals carry identity.",
    "fastapi": "Protection is Depends(...) on the route or on the router/app (dependencies=[...]); a path/query "
               "parameter named user_id that the handler never compares with the authenticated user is not an "
               "ownership check. Request models without Field constraints accept unbounded input.",
    "flask": "@login_required / before_request hooks / blueprint before_request; flask-login current_user. "
             "Routes without any of these are public. debug=True exposes the Werkzeug console.",
    "django": "MIDDLEWARE order, @login_required, permission_classes / authentication_classes on DRF views, "
              "get_queryset filtering by request.user for object-level control; DEFAULT_PERMISSION_CLASSES in settings.",
    "spring": "Spring Security filter chain / @PreAuthorize / antMatchers rules; a method-level @RequestMapping is a "
              "route, not a prefix; missing @PreAuthorize on a sibling of protected methods is a classic gap.",
    "nextjs": "Route handlers in app/**/route.ts and pages/api/**; middleware.ts matcher decides which paths get "
              "auth; server actions are public endpoints; basePath is in next.config.js.",
    "llm-agents": "Untrusted text can reach the model through user input, retrieved documents, tool results, emails "
                  "and web pages. Dangerous tools need an approval gate that the model/job cannot grant itself; "
                  "approval keyed on a name the caller supplies is self-approval; auto-approve flags that fail open "
                  "are findings; system prompts and other users' conversations must not be reachable.",
    "jwt": "Check algorithm pinning (none/HS-RS confusion), expiry length, revocation after logout/password change, "
           "secret strength/default, and whether the token is validated on every route that relies on it.",
}
