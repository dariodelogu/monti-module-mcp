<?php
	namespace App\Modules\Mcp\OAuth;

	class Client extends \App\System\MVC\Model {

		protected $table = "mcp_clients";

		protected $casts = [
			"redirect_uris" => "array"
		];

		/**
		 * Hosts that mean the computer of the user.
		 */
		private const LOOPBACK_HOSTS = [
			"localhost",
			"127.0.0.1",
			"[::1]"
		];

		/**
		 * The client described by the metadata document at the address.
		 */
		public static function resolve(string $client_id): ?self {
			if(!ClientMetadataDocument::isDocumentUrl($client_id)) {
				return null;
			}
			$client = self::where("client_id", $client_id)->first();
			$is_fresh = $client !== null && $client->updated_at->gt(\Carbon\Carbon::now()->subSeconds((int)config("mcp.client_document_lifetime_seconds", 3600)));
			if($is_fresh) {
				return $client;
			}
			$document = ClientMetadataDocument::fetch($client_id);
			if($document === null) {
				return null;
			}
			$client = $client ?? new self();
			$client->client_id = $client_id;
			$client->name = $document["name"];
			$client->redirect_uris = $document["redirect_uris"];
			$client->updated_at = \Carbon\Carbon::now();
			$client->save();
			return $client;
		}

		/** Hosts trusted over https, from config/mcp.php, key "redirect_hosts". */
		public static function trustedHosts(): array {
			return (array)config("mcp.redirect_hosts", []);
		}

		public static function isLoopbackUri(string $uri): bool {
			return in_array(parse_url($uri, PHP_URL_HOST), self::LOOPBACK_HOSTS, true);
		}

		/**
		 * Codes go only to the known programs over https, or to the computer of the user.
		 * The hosts are listed in config/mcp.php with the key "redirect_hosts".
		 */
		public static function isAllowedRedirectUri(string $redirect_uri): bool {
			if(strlen($redirect_uri) > 500 || !self::isUnambiguousUri($redirect_uri)) {
				return false;
			}
			$parts = parse_url($redirect_uri);
			if($parts === false || empty($parts["host"]) || isset($parts["fragment"]) || isset($parts["user"]) || isset($parts["pass"])) {
				return false;
			}
			$scheme = $parts["scheme"] ?? "";
			$host = strtolower($parts["host"]);
			if(in_array($host, self::LOOPBACK_HOSTS, true)) {
				return $scheme === "http" || $scheme === "https";
			}
			return $scheme === "https" && in_array($host, self::trustedHosts(), true);
		}

		/**
		 * PHP and the browsers don't read the host in the same way when there are backslashes,
		 * "@", spaces or other unusual characters: the user would see a host and the code would go to another.
		 */
		private static function isUnambiguousUri(string $uri): bool {
			if(preg_match('/^[\x21-\x7E]+$/D', $uri) !== 1 || str_contains($uri, "\\")) {
				return false;
			}
			//scheme, then only letters, numbers, dots, hyphens, an IPv6 in brackets and the port
			return preg_match('#^https?://(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]+)(:[0-9]{1,5})?([/?]|$)#D', $uri) === 1;
		}

		/**
		 * The address must be one of the document. On the computer of the user the port can change (RFC 8252).
		 */
		public function hasRedirectUri(string $redirect_uri): bool {
			if(!self::isAllowedRedirectUri($redirect_uri)) {
				return false;
			}
			foreach($this->redirect_uris as $declared_uri) {
				if($declared_uri === $redirect_uri) {
					return true;
				}
				if(self::withoutLoopbackPort($declared_uri) === self::withoutLoopbackPort($redirect_uri)) {
					return true;
				}
			}
			return false;
		}

		/**
		 * Removes the port, to compare loopback addresses.
		 * @param      string  $uri  Address
		 * @return     string
		 */
		private static function withoutLoopbackPort(string $uri): string {
			$parts = parse_url($uri);
			if(!in_array($parts["host"] ?? "", self::LOOPBACK_HOSTS, true)) {
				return $uri;
			}
			return ($parts["scheme"] ?? "") . "://" . $parts["host"] . ($parts["path"] ?? "") . "?" . ($parts["query"] ?? "");
		}
	}