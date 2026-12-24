<?php
	namespace App\Modules\Mcp;

	use App\Modules\Mcp\OAuth\Client;
	use App\Modules\Mcp\OAuth\Token;
	use App\Modules\Users\User;
	use App\System\Http\ServerRequest;
	use Laminas\Diactoros\Response\EmptyResponse;
	use Laminas\Diactoros\Response\JsonResponse;

	class Server extends \App\System\MVC\Controller {

		private const PROTOCOL_VERSION = "2026-07-28";

		private const META_VERSION = "io.modelcontextprotocol/protocolVersion";

		private const META_CAPABILITIES = "io.modelcontextprotocol/clientCapabilities";

		private const META_SERVER_INFO = "io.modelcontextprotocol/serverInfo";

		/** How long a client can keep the answer of server/discover, in milliseconds. */
		private const DISCOVER_TTL_MS = 3600000;

		/**
		 * JSON-RPC and MCP error codes.
		 */
		private const PARSE_ERROR = -32700;

		private const INVALID_REQUEST = -32600;

		private const METHOD_NOT_FOUND = -32601;

		private const INVALID_PARAMS = -32602;

		/**
		 * MCP: headers different from the body.
		 */
		private const HEADER_MISMATCH = -32020;

		/**
		 * MCP: unsupported protocol version.
		 */
		private const UNSUPPORTED_VERSION = -32022;

		/**
		 * 405 for the methods other than POST.
		 * @return     EmptyResponse  405
		 */
		public function methodNotAllowed() {
			return new EmptyResponse(405, [
				"Allow" => "POST"
			]);
		}

		/**
		 * Checks origin, token and permission, then runs the JSON-RPC message.
		 * @param      ServerRequest  $request  Current request
		 * @return     \Psr\Http\Message\ResponseInterface
		 */
		public function handle(ServerRequest $request) {
			if(!$this->hasAllowedOrigin($request)) {
				return new JsonResponse([
					"error" => "invalid_origin"
				], 403);
			}
			$user = Token::findUserByAccessToken($this->getBearerToken($request));
			if($user === null) {
				//the header tells the client where the login starts
				return new JsonResponse([
					"error" => "invalid_token"
				], 401, [
					"WWW-Authenticate" => 'Bearer resource_metadata="' . \Domain::getOrigin() . '/.well-known/oauth-protected-resource"'
				]);
			}
			//the tools do what the admin does: same permission
			if(!$user->can("admin.access")) {
				return new JsonResponse([
					"error" => "insufficient_scope"
				], 403);
			}
			//for the rest of the request this is the logged user
			\App\Modules\Users\Auth::$user = $user;

			$message = json_decode((string)$request->getBody(), true);
			if(!is_array($message)) {
				return $this->error(null, self::PARSE_ERROR, "Parse error", 400);
			}
			if(!isset($message["method"]) || !is_string($message["method"])) {
				return $this->error($message["id"] ?? null, self::INVALID_REQUEST, "Invalid request", 400);
			}
			//notifications have no id and want no answer
			if(!array_key_exists("id", $message)) {
				return new EmptyResponse(202);
			}
			$id = $message["id"];
			$method = $message["method"];
			$params = is_array($message["params"] ?? null) ? $message["params"] : [];

			return $this->dispatch($request, $user, $id, $method, $params);
		}

		/**
		 * A browser sends the origin of the page: only this site and the trusted programs can call the server.
		 * The programs outside a browser send none.
		 */
		private function hasAllowedOrigin(ServerRequest $request): bool {
			$origin = $request->getHeaderLine("Origin");
			if($origin === "" || $origin === \Domain::getOrigin()) {
				return true;
			}
			return Client::isAllowedRedirectUri($origin);
		}

		/**
		 * Validates _meta, headers and version, then runs the method.
		 * @param      ServerRequest  $request  Current request
		 * @param      User  $user  User of the token
		 * @param      mixed  $id  JSON-RPC message id
		 * @param      string  $method  MCP method
		 * @param      array  $params  Method parameters
		 * @return     JsonResponse
		 */
		private function dispatch(ServerRequest $request, User $user, mixed $id, string $method, array $params) {
			$meta = is_array($params["_meta"] ?? null) ? $params["_meta"] : [];
			$version = $meta[self::META_VERSION] ?? null;
			if(!is_string($version) || !is_array($meta[self::META_CAPABILITIES] ?? null)) {
				return $this->error($id, self::INVALID_PARAMS, "Missing protocol version or client capabilities in _meta", 400);
			}
			//the headers repeat what the body says, so proxies can read it
			$expected_headers = [
				"MCP-Protocol-Version" => $version,
				"Mcp-Method" => $method
			];
			if($method === "tools/call") {
				$expected_headers["Mcp-Name"] = is_string($params["name"] ?? null) ? $params["name"] : "";
			}
			foreach($expected_headers as $header_name => $expected_value) {
				if($this->readHeader($request, $header_name) !== $expected_value) {
					return $this->error($id, self::HEADER_MISMATCH, "Header mismatch: " . $header_name . " is missing or different from the body", 400);
				}
			}
			if($version !== self::PROTOCOL_VERSION) {
				return $this->error($id, self::UNSUPPORTED_VERSION, "Unsupported protocol version", 400, [
					"supported" => [
						self::PROTOCOL_VERSION
					],
					"requested" => $version
				]);
			}

			switch($method) {
				case "server/discover":
					return $this->completeResult($id, [
						"supportedVersions" => [
							self::PROTOCOL_VERSION
						],
						"capabilities" => [
							"tools" => (object)[]
						],
						"ttlMs" => self::DISCOVER_TTL_MS,
						"cacheScope" => "private"
					]);
				case "tools/list":
					//the permissions can change at any time: the list is not cached
					return $this->completeResult($id, [
						"tools" => ToolRegistry::forUser($user)->describe(),
						"ttlMs" => 0,
						"cacheScope" => "private"
					]);
				case "tools/call":
					$tool = $this->findTool($user, $params);
					if($tool === null) {
						return $this->error($id, self::INVALID_PARAMS, "Unknown tool");
					}
					return $this->completeResult($id, $this->callTool($tool, (array)($params["arguments"] ?? [])));
				default:
					return $this->error($id, self::METHOD_NOT_FOUND, "Method not found", 404);
			}
		}

		private function findTool(User $user, array $params): ?array {
			$tool_name = $params["name"] ?? null;
			return is_string($tool_name) ? ToolRegistry::forUser($user)->find($tool_name) : null;
		}

		/** A value that can't go in a header as it is arrives encoded: =?base64?...?= */
		private function readHeader(ServerRequest $request, string $name): string {
			$value = $request->getHeaderLine($name);
			if(preg_match('/^=\?base64\?(.*)\?=$/D', $value, $matches) === 1) {
				return (string)base64_decode($matches[1], true);
			}
			return $value;
		}

		/**
		 * @param      ServerRequest  $request  Current request
		 * @return     string  Empty if missing
		 */
		private function getBearerToken(ServerRequest $request): string {
			$header = $request->getHeaderLine("Authorization");
			if(!preg_match("/^Bearer\s+(\S+)$/i", $header, $matches)) {
				return "";
			}
			return $matches[1];
		}

		private function getServerInfo(): array {
			return [
				"name" => \Project::get()->name,
				"version" => "1.0.0"
			];
		}

		/**
		 * Runs a tool. Its errors are part of the result, so the agent can read and fix them.
		 */
		private function callTool(array $tool, array $arguments): array {
			try {
				$data = ($tool["handler"])($arguments);
				$is_error = false;
			}
			catch(ToolException $exception) {
				$data = $exception->getMessage();
				$is_error = true;
			}
			return [
				"content" => [
					[
						"type" => "text",
						"text" => is_string($data) ? $data : json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES)
					]
				],
				"isError" => $is_error
			];
		}

		/** A result that says it is complete and who answers. */
		private function completeResult(mixed $id, array $result) {
			return $this->result($id, array_merge([
				"resultType" => "complete"
			], $result, [
				"_meta" => [
					self::META_SERVER_INFO => $this->getServerInfo()
				]
			]));
		}

		/**
		 * @param      mixed  $id  Message id
		 * @param      mixed  $result  Result
		 * @return     JsonResponse
		 */
		private function result(mixed $id, mixed $result) {
			return new JsonResponse([
				"jsonrpc" => "2.0",
				"id" => $id,
				"result" => $result
			]);
		}

		/**
		 * @param      mixed  $id  Message id
		 * @param      int  $code  Error code
		 * @param      string  $message  Error message
		 * @param      int  $status  HTTP status
		 * @param      array|null  $data  Additional error data
		 * @return     JsonResponse
		 */
		private function error(mixed $id, int $code, string $message, int $status = 200, ?array $data = null) {
			$error = [
				"code" => $code,
				"message" => $message
			];
			if($data !== null) {
				$error["data"] = $data;
			}
			return new JsonResponse([
				"jsonrpc" => "2.0",
				"id" => $id,
				"error" => $error
			], $status);
		}
	}