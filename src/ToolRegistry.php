<?php
	namespace App\Modules\Mcp;

	class ToolRegistry {

		/**
		 * @var        array  Tools by name
		 */
		private array $tools = [];

		/**
		 * Only the tools the user has the permission to use.
		 */
		public static function forUser(\App\Modules\Users\User $user): self {
			$registry = new self();
			\App\System\Events\Manager::getEvent("mcp.onRegisterTools")->dispatch($registry);
			$registry->tools = array_filter($registry->tools, fn(array $tool) => $user->can($tool["permission"]));
			return $registry;
		}

		/**
		 * Adds a tool.
		 *
		 * @param array $tool Keys: name, description, permission, input_schema (JSON Schema),
		 *                    handler (receives the arguments, returns array or string, throws ToolException)
		 */
		public function add(array $tool): void {
			$required_keys = ["name", "description", "permission", "input_schema", "handler"];
			$missing_keys = array_diff($required_keys, array_keys($tool));
			if(!empty($missing_keys)) {
				//a tool without permission would make the list fail for every user
				error_log("MCP tool " . ($tool["name"] ?? "without name") . " not registered, missing keys: " . implode(", ", $missing_keys));
				return;
			}
			$this->tools[$tool["name"]] = $tool;
		}

		public function find(string $name): ?array {
			return $this->tools[$name] ?? null;
		}

		/**
		 * The list in the format of the protocol.
		 */
		public function describe(): array {
			return array_values(array_map(fn(array $tool) => [
				"name" => $tool["name"],
				"description" => $tool["description"],
				"inputSchema" => $tool["input_schema"]
			], $this->tools));
		}
	}