<?php
	use App\Modules\Mcp\OAuth\OAuthController;
	use App\Modules\Mcp\Server;

	//MCP endpoint: only POST, the server never opens a stream
	router()->post("/mcp", [Server::class, "handle"])->name("mcp.endpoint")->withoutLanguage();
	router()->get("/mcp", [Server::class, "methodNotAllowed"])->withoutLanguage();

	//discovery: how a client finds where to log in
	router()->get("/.well-known/oauth-protected-resource", [OAuthController::class, "protectedResourceMetadata"])->withoutLanguage();
	router()->get("/.well-known/oauth-protected-resource/mcp", [OAuthController::class, "protectedResourceMetadata"])->withoutLanguage();
	router()->get("/.well-known/oauth-authorization-server", [OAuthController::class, "authorizationServerMetadata"])->withoutLanguage();
	router()->get("/.well-known/oauth-authorization-server/mcp", [OAuthController::class, "authorizationServerMetadata"])->withoutLanguage();

	router()->get("/mcp/oauth/authorize", [OAuthController::class, "showConsent"])->name("mcp.oauth.authorize")->withoutLanguage();
	router()->post("/mcp/oauth/authorize", [OAuthController::class, "storeConsent"])->name("mcp.oauth.consent")->withoutLanguage();
	router()->post("/mcp/oauth/token", [OAuthController::class, "token"])->withoutLanguage();

	router()->get("/admin/mcp", [\App\Modules\Mcp\Mcp::class, "admin_instructions"])->name("mcp.admin.instructions")->middleware(\App\Modules\Users\Middlewares\IsLogged::class)->middleware(\App\Modules\Admin\Middlewares\AdminMiddleware::class);
	router()->post("/admin/mcp/revoke", [\App\Modules\Mcp\Mcp::class, "admin_revoke"])->name("mcp.admin.revoke")->middleware(\App\Modules\Users\Middlewares\IsLogged::class)->middleware(\App\Modules\Admin\Middlewares\AdminMiddleware::class);
