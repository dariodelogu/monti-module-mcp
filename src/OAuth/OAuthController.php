<?php
	namespace App\Modules\Mcp\OAuth;

	use App\System\Http\ServerRequest;
	use Laminas\Diactoros\Response\JsonResponse;

	class OAuthController extends \App\System\MVC\Controller {

		/**
		 * OAuth protected resource metadata (RFC 9728).
		 * @return     JsonResponse
		 */
		public function protectedResourceMetadata() {
			$origin = \Domain::getOrigin();
			return new JsonResponse([
				"resource" => $origin . "/mcp",
				"authorization_servers" => [
					$origin
				],
				"bearer_methods_supported" => [
					"header"
				]
			]);
		}

		/**
		 * OAuth authorization server metadata (RFC 8414).
		 * @return     JsonResponse
		 */
		public function authorizationServerMetadata() {
			$origin = \Domain::getOrigin();
			return new JsonResponse([
				"issuer" => $origin,
				"authorization_endpoint" => $origin . "/mcp/oauth/authorize",
				"token_endpoint" => $origin . "/mcp/oauth/token",
				"response_types_supported" => [
					"code"
				],
				"grant_types_supported" => [
					"authorization_code",
					"refresh_token"
				],
				"code_challenge_methods_supported" => [
					"S256"
				],
				"token_endpoint_auth_methods_supported" => [
					"none"
				],
				"client_id_metadata_document_supported" => true,
				"authorization_response_iss_parameter_supported" => true
			]);
		}

		/**
		 * Login first, then consent. 400 if the request is not valid.
		 * @param      ServerRequest  $request  Authorization request
		 * @return     mixed  Module view "Mcp::consent" or redirect to the login
		 */
		public function showConsent(ServerRequest $request) {
			$authorization = $this->readAuthorizationRequest($request->getQueryParams());
			//an unknown client or address must not receive a redirect
			abort_if($authorization === null, 400);

			if(!\Auth::isLogged()) {
				//after the login the user comes back here with the same parameters
				\Session::set("login_redirect_url", "/mcp/oauth/authorize?" . $request->getUri()->getQuery());
				return redirect(url("users.login"));
			}
			abort_if(!\Auth::user()->can("admin.access"), 403);
			//inside a frame of another site the user could be led to press Authorize
			header("X-Frame-Options: DENY");
			header("Content-Security-Policy: frame-ancestors 'none'");
			return module_view("Mcp::consent", [
				"client" => $authorization["client"],
				"parameters" => $authorization["parameters"],
				"redirect_host" => parse_url($authorization["parameters"]["redirect_uri"], PHP_URL_HOST),
				"is_local_redirect" => Client::isLoopbackUri($authorization["parameters"]["redirect_uri"]),
				"user" => \Auth::user()
			]);
		}

		/**
		 * Redirects to the client with the code or "access_denied".
		 * @param      ServerRequest  $request  Submitted consent form
		 * @return     \App\System\Http\RedirectResponse
		 */
		public function storeConsent(ServerRequest $request) {
			$authorization = $this->readAuthorizationRequest($request->all());
			abort_if($authorization === null || !\Auth::isLogged(), 400);
			abort_if(!\Auth::user()->can("admin.access"), 403);
			$parameters = $authorization["parameters"];

			$answer = [
				"error" => "access_denied"
			];
			if($request->input("decision") === "allow") {
				$answer = [
					"code" => AuthorizationCode::issue(
						$parameters["client_id"],
						\Auth::id(),
						$parameters["redirect_uri"],
						$parameters["code_challenge"]
					)
				];
			}
			if($parameters["state"] !== "") {
				$answer["state"] = $parameters["state"];
			}
			//the client checks the answer comes from the server it asked (RFC 9207)
			$answer["iss"] = \Domain::getOrigin();
			$separator = str_contains($parameters["redirect_uri"], "?") ? "&" : "?";
			return redirect($parameters["redirect_uri"] . $separator . http_build_query($answer));
		}

		/**
		 * Exchanges an authorization code or a refresh token.
		 * @param      ServerRequest  $request  Token request
		 * @return     JsonResponse
		 */
		public function token(ServerRequest $request) {
			//every parameter is a text, the others are ignored
			$data = array_filter($request->all(), "is_string");
			$client_id = $data["client_id"] ?? "";
			$grant_type = $data["grant_type"] ?? "";
			if(!$this->isThisServer($data["resource"] ?? "")) {
				return $this->oauthError("invalid_target");
			}

			if($grant_type === "authorization_code") {
				$authorization_code = AuthorizationCode::consume($data["code"] ?? "");
				$is_valid = $authorization_code !== null
					&& $authorization_code->client_id === $client_id
					&& $authorization_code->redirect_uri === ($data["redirect_uri"] ?? "")
					&& $authorization_code->isVerifiedBy($data["code_verifier"] ?? "");
				if(!$is_valid) {
					return $this->oauthError("invalid_grant");
				}
				return $this->tokenResponse(Token::issue($client_id, $authorization_code->user_id));
			}

			if($grant_type === "refresh_token") {
				$tokens = Token::rotate($data["refresh_token"] ?? "", $client_id);
				if($tokens === null) {
					return $this->oauthError("invalid_grant");
				}
				return $this->tokenResponse($tokens);
			}

			return $this->oauthError("unsupported_grant_type");
		}

		/**
		 * Null if the request is not valid.
		 * @param      array  $input  Query or form parameters
		 * @return     array|null  Client and parameters, null if the request is not valid
		 */
		private function readAuthorizationRequest(array $input): ?array {
			$parameters = [];
			foreach([
				"response_type",
				"client_id",
				"redirect_uri",
				"code_challenge",
				"code_challenge_method",
				"state",
				"resource"
			] as $name) {
				$value = $input[$name] ?? "";
				$parameters[$name] = is_string($value) ? $value : "";
			}
			$client = Client::resolve($parameters["client_id"]);
			$is_valid = $client !== null
				&& $client->hasRedirectUri($parameters["redirect_uri"])
				&& $this->isThisServer($parameters["resource"])
				&& $parameters["response_type"] === "code"
				&& $parameters["code_challenge_method"] === "S256"
				&& preg_match("/^[A-Za-z0-9_-]{43,128}$/", $parameters["code_challenge"]) === 1;
			if(!$is_valid) {
				return null;
			}
			return [
				"client" => $client,
				"parameters" => $parameters
			];
		}

		/** The tokens are only for this server (RFC 8707). Empty when the client doesn't say. */
		private function isThisServer(string $resource): bool {
			if($resource === "") {
				return true;
			}
			$origin = \Domain::getOrigin();
			return in_array(rtrim($resource, "/"), [
				$origin,
				$origin . "/mcp"
			], true);
		}

		/**
		 * Not cacheable response.
		 * @param      array  $tokens  Answer of the token endpoint
		 * @return     JsonResponse
		 */
		private function tokenResponse(array $tokens) {
			return new JsonResponse($tokens, 200, [
				"Cache-Control" => "no-store"
			]);
		}

		/**
		 * @param      string  $error  Error code
		 * @param      int  $status  HTTP status
		 * @return     JsonResponse
		 */
		private function oauthError(string $error, int $status = 400) {
			return new JsonResponse([
				"error" => $error
			], $status);
		}
	}