<?php
	namespace App\Modules\Mcp;

	class Bootstrap {

		/**
		 * Excludes the machine endpoints from CSRF and revokes the tokens on password change.
		 */
		public function init() {
			new Mcp()->load_routes();
			\App\System\MVC\View\View::addModuleSourcePath(__DIR__ . "/views", "Mcp");
			\App\System\Project::pushModule("Mcp", Mcp::class);

			//called by programs: no session and no CSRF token. The consent form keeps the check
			\App\System\Events\Manager::getEvent("system.onBooted")->addListener(function() {
				\App\System\Router\Router::addCSRFException("/mcp");
				\App\System\Router\Router::addCSRFException("/mcp/oauth/token");
			});
			//who changes the password may have been robbed of it: the programs must log in again
			\App\System\Events\Manager::getEvent("system.onBooted")->addListener(function() {
				\App\Modules\Users\User::updated(function(\App\Modules\Users\User $user) {
					if($user->wasChanged("password")) {
						OAuth\Token::revokeAll($user->id);
					}
				});
			});
			\App\System\Events\Manager::getEvent("robots.onGenerate")->addListener(function(\App\Classes\Robots\Robots $robots) {
				$robots->disallow("/mcp/");
			});
		}
	}