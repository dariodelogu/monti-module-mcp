<?php
	namespace App\Modules\Mcp\OAuth;

	class AuthorizationCode extends \App\System\MVC\Model {

		protected $table = "mcp_authorization_codes";

		private const LIFETIME_SECONDS = 300;

		protected $casts = [
			"expires_at" => "datetime"
		];

		/**
		 * @return string The code to send to the client
		 */
		public static function issue(string $client_id, int $user_id, string $redirect_uri, string $code_challenge): string {
			$code = bin2hex(random_bytes(32));
			$authorization_code = new self();
			$authorization_code->code_hash = hash("sha256", $code);
			$authorization_code->client_id = $client_id;
			$authorization_code->user_id = $user_id;
			$authorization_code->redirect_uri = $redirect_uri;
			$authorization_code->code_challenge = $code_challenge;
			$authorization_code->expires_at = \Carbon\Carbon::now()->addSeconds(self::LIFETIME_SECONDS);
			$authorization_code->save();
			return $code;
		}

		/**
		 * Reads and deletes a code, so it can't be used twice.
		 *
		 * @return self|null Null if unknown, expired or already used
		 */
		public static function consume(string $code): ?self {
			$authorization_code = self::where("code_hash", hash("sha256", $code))->first();
			if($authorization_code === null) {
				return null;
			}
			//with two requests at the same time only one deletes the row
			$deleted_rows = self::where("id", $authorization_code->id)->delete();
			if($deleted_rows !== 1 || $authorization_code->expires_at->isPast()) {
				return null;
			}
			return $authorization_code;
		}

		/**
		 * PKCE check (S256).
		 * @param      string  $code_verifier  Verifier sent by the client
		 * @return     bool
		 */
		public function isVerifiedBy(string $code_verifier): bool {
			$challenge = rtrim(strtr(base64_encode(hash("sha256", $code_verifier, true)), "+/", "-_"), "=");
			return hash_equals($this->code_challenge, $challenge);
		}
	}