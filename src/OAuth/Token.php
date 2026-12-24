<?php
	namespace App\Modules\Mcp\OAuth;

	use App\Modules\Users\User;

	class Token extends \App\System\MVC\Model {

		protected $table = "mcp_tokens";

		protected $casts = [
			"access_expires_at" => "datetime",
			"refresh_expires_at" => "datetime"
		];

		/**
		 * @return array The answer of the token endpoint
		 */
		public static function issue(string $client_id, int $user_id): array {
			$access_token = bin2hex(random_bytes(32));
			$refresh_token = bin2hex(random_bytes(32));
			$token = new self();
			$token->client_id = $client_id;
			$token->user_id = $user_id;
			$token->access_token_hash = hash("sha256", $access_token);
			$token->refresh_token_hash = hash("sha256", $refresh_token);
			$token->access_expires_at = \Carbon\Carbon::now()->addSeconds((int)config("mcp.access_token_lifetime_seconds", 3600));
			$token->refresh_expires_at = \Carbon\Carbon::now()->addDays((int)config("mcp.refresh_token_lifetime_days", 30));
			$token->save();
			return [
				"access_token" => $access_token,
				"token_type" => "Bearer",
				"expires_in" => (int)config("mcp.access_token_lifetime_seconds", 3600),
				"refresh_token" => $refresh_token
			];
		}

		/**
		 * A refresh token works once: a new couple replaces it.
		 *
		 * @return array|null Null if the token or its user are no more valid
		 */
		public static function rotate(string $refresh_token, string $client_id): ?array {
			$token = self::where("refresh_token_hash", hash("sha256", $refresh_token))
				->where("client_id", $client_id)
				->first();
			if($token === null) {
				return null;
			}
			$deleted_rows = self::where("id", $token->id)->delete();
			if($deleted_rows !== 1 || $token->refresh_expires_at->isPast() || self::findEnabledUser($token->user_id) === null) {
				return null;
			}
			return self::issue($client_id, $token->user_id);
		}

		/**
		 * Null if the token is not valid or the user is disabled.
		 * @param      string  $access_token  Access token
		 * @return     User|null
		 */
		public static function findUserByAccessToken(string $access_token): ?User {
			if($access_token === "") {
				return null;
			}
			$token = self::where("access_token_hash", hash("sha256", $access_token))->first();
			if($token === null || $token->access_expires_at->isPast()) {
				return null;
			}
			return self::findEnabledUser($token->user_id);
		}

		/**
		 * Clients that can still act for a user, one for each client and user.
		 *
		 * @param int|null $user_id Null for the connections of every enabled user
		 *
		 * @return \Illuminate\Support\Collection Items with client_id, name, user and last_used_at
		 */
		public static function activeConnections(?int $user_id = null): \Illuminate\Support\Collection {
			$tokens = self::where("refresh_expires_at", ">", \Carbon\Carbon::now())
				->when($user_id !== null, fn($query) => $query->where("user_id", $user_id))
				->orderByDesc("created_at")
				->get()
				->unique(fn(Token $token) => $token->user_id . " " . $token->client_id);
			$client_names = Client::whereIn("client_id", $tokens->pluck("client_id"))->pluck("name", "client_id");
			$users = User::where("enabled", 1)
				->whereIn("id", $tokens->pluck("user_id"))
				->get()
				->keyBy("id");
			return $tokens
				->filter(fn(Token $token) => isset($users[$token->user_id]))
				->map(fn(Token $token) => [
					"client_id" => $token->client_id,
					"name" => $client_names[$token->client_id] ?? $token->client_id,
					"user" => $users[$token->user_id],
					//a new token is created at every renewal
					"last_used_at" => $token->created_at
				])
				->values();
		}

		/**
		 * Deletes tokens and pending codes of every client of a user.
		 */
		public static function revokeAll(int $user_id): void {
			self::where("user_id", $user_id)->delete();
			AuthorizationCode::where("user_id", $user_id)->delete();
		}

		/**
		 * Deletes tokens and pending codes of a client for a user.
		 */
		public static function revoke(int $user_id, string $client_id): void {
			self::where("user_id", $user_id)->where("client_id", $client_id)->delete();
			AuthorizationCode::where("user_id", $user_id)->where("client_id", $client_id)->delete();
		}

		private static function findEnabledUser(int $user_id): ?User {
			return User::where("enabled", 1)->find($user_id);
		}
	}