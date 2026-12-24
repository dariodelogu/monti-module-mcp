<?php
	namespace App\Modules\Mcp;

	use Illuminate\Database\Schema\Blueprint;

	class Mcp extends \App\System\MVC\Controller {

		public function boot_admin() {
			\App\Modules\Admin\MenuComposer\MenuComposer::push([
				"title" => "MCP",
				"link" => url("mcp.admin.instructions"),
				"icon" => "bi bi-plug"
			], "mcp");
		}

		/**
		 * How to connect an agent to this site, with the tools the logged user can use.
		 */
		public function admin_instructions() {
			//short name of the server in the client, from the name of the project
			$server_name = trim(preg_replace("/[^a-z0-9]+/", "-", mb_strtolower(\Project::get()->name)), "-");
			//who can see the users also sees their connections
			$shows_all_connections = \Auth::user()->can("users.show");
			return module_view("Mcp::admin/instructions", [
				"server_name" => $server_name ?: "monti",
				"server_url" => \Domain::getOrigin() . "/mcp",
				"tools" => ToolRegistry::forUser(\Auth::user())->describe(),
				"connections" => OAuth\Token::activeConnections($shows_all_connections ? null : \Auth::id()),
				"shows_all_connections" => $shows_all_connections
			]);
		}

		/**
		 * Removes the access of a client to the account of the logged user.
		 */
		public function admin_revoke(\App\System\Http\ServerRequest $request) {
			OAuth\Token::revoke(\Auth::id(), (string)$request->input("client_id", ""));
			return redirect(url("mcp.admin.instructions"));
		}

		public function setup(array $options = []) {
			$this->copyResources("Mcp", [
				"only" => [
					"config"
				]
			]);
		}

		public function setupDatabase(array $options = []) {
			$schema = \App\System\Database::schema();

			if(!$schema->hasTable("mcp_clients")) {
				$schema->create("mcp_clients", function(Blueprint $table) {
					$table->integer("id", true);
					$table->string("client_id");
					$table->string("name", 150);
					$table->text("redirect_uris");
					$table->dateTime("created_at")->useCurrent();
					$table->dateTime("updated_at")->useCurrent();
					$table->unique("client_id");
				});
			}

			if(!$schema->hasTable("mcp_authorization_codes")) {
				$schema->create("mcp_authorization_codes", function(Blueprint $table) {
					$table->integer("id", true);
					$table->char("code_hash", 64);
					$table->string("client_id");
					$table->integer("user_id");
					$table->string("redirect_uri", 500);
					$table->string("code_challenge", 128);
					$table->dateTime("expires_at");
					$table->dateTime("created_at")->useCurrent();
					$table->dateTime("updated_at")->useCurrent();
					$table->unique("code_hash");
				});
			}

			if(!$schema->hasTable("mcp_tokens")) {
				$schema->create("mcp_tokens", function(Blueprint $table) {
					$table->integer("id", true);
					$table->string("client_id");
					$table->integer("user_id");
					$table->char("access_token_hash", 64);
					$table->char("refresh_token_hash", 64);
					$table->dateTime("access_expires_at");
					$table->dateTime("refresh_expires_at");
					$table->dateTime("created_at")->useCurrent();
					$table->dateTime("updated_at")->useCurrent();
					$table->unique("access_token_hash");
					$table->unique("refresh_token_hash");
					$table->index("user_id");
				});
			}
		}
	}
