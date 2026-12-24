<?php
	namespace App\Modules\Mcp\OAuth;

	class ClientMetadataDocument {

		/** A longer address doesn't fit in the database. */
		private const MAX_URL_LENGTH = 255;

		private const TIMEOUT_SECONDS = 5;

		/**
		 * Whether the id of a client is the address of its document, on a trusted host.
		 */
		public static function isDocumentUrl(string $client_id): bool {
			if(strlen($client_id) > self::MAX_URL_LENGTH || !str_starts_with($client_id, "https://")) {
				return false;
			}
			if(!Client::isAllowedRedirectUri($client_id)) {
				return false;
			}
			$parts = parse_url($client_id);
			$has_path = isset($parts["path"]) && $parts["path"] !== "/";
			return $has_path && in_array(strtolower($parts["host"]), Client::trustedHosts(), true);
		}

		/**
		 * @return array{name: string, redirect_uris: array<int, string>}|null Null if the document can't be read or is not valid
		 */
		public static function fetch(string $url): ?array {
			if(!self::isDocumentUrl($url)) {
				return null;
			}
			$body = self::download($url);
			$document = $body === null ? null : json_decode($body, true);
			if(!is_array($document) || ($document["client_id"] ?? null) !== $url) {
				return null;
			}
			$name = $document["client_name"] ?? null;
			$redirect_uris = $document["redirect_uris"] ?? null;
			if(!is_string($name) || !is_array($redirect_uris)) {
				return null;
			}
			//the programs have no secret: only PKCE
			if(($document["token_endpoint_auth_method"] ?? "none") !== "none") {
				return null;
			}
			$allowed_uris = array_filter($redirect_uris, fn($uri) => is_string($uri) && Client::isAllowedRedirectUri($uri));
			if(empty($allowed_uris)) {
				return null;
			}
			return [
				"name" => mb_substr($name, 0, 150),
				"redirect_uris" => array_values($allowed_uris)
			];
		}

		/**
		 * No redirects. Null on failure or over the limits.
		 * @param      string  $url  Document address
		 * @return     string|null  Null on failure
		 */
		private static function download(string $url): ?string {
			$body = "";
			$max_document_bytes = (int)config("mcp.client_document_max_bytes", 65536);
			$request = curl_init($url);
			curl_setopt_array($request, [
				//another address could be anywhere
				CURLOPT_FOLLOWLOCATION => false,
				CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
				CURLOPT_TIMEOUT => self::TIMEOUT_SECONDS,
				CURLOPT_HTTPHEADER => [
					"Accept: application/json"
				],
				//stops a document that is too big
				CURLOPT_WRITEFUNCTION => function($handle, string $chunk) use (&$body, $max_document_bytes): int {
					$body .= $chunk;
					return strlen($body) > $max_document_bytes ? 0 : strlen($chunk);
				}
			]);
			$is_downloaded = curl_exec($request);
			$status = curl_getinfo($request, CURLINFO_RESPONSE_CODE);
			if(!$is_downloaded || $status !== 200) {
				error_log("MCP client document not read: " . $url . " (status " . $status . " " . curl_error($request) . ")");
				return null;
			}
			return $body;
		}
	}