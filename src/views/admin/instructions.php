<?php
	\Document::get()->title = __("Connect with MCP");
	$this->parent(module_view("Admin::template"));

	$is_secure_url = str_starts_with($server_url, "https://");
	$terminal_command = "claude mcp add --transport http " . $server_name . " " . $server_url;
?>

<?php $this->start_style() ?>
	<style>
		.mcp-steps {
			counter-reset: mcp-step;
			list-style: none;
			margin: 0;
			padding: 0;
		}

		.mcp-steps > li {
			counter-increment: mcp-step;
			position: relative;
			min-height: 28px;
			padding: 3px 0 0 44px;
		}

		.mcp-steps > li + li {
			margin-top: 16px;
		}

		.mcp-steps > li::before {
			content: counter(mcp-step);
			position: absolute;
			top: 0;
			left: 0;
			width: 28px;
			height: 28px;
			border-radius: 50%;
			background-color: var(--bs-primary-bg-subtle);
			color: var(--bs-primary-text-emphasis);
			font-size: 0.875rem;
			font-weight: 600;
			line-height: 28px;
			text-align: center;
		}
	</style>
<?php $this->stop_style(["id" => "mcp-instructions-css"]) ?>

<?php $this->start_section("admin_content") ?>
	<div class="mcp-page">
		<p><?= __("An AI agent like Claude can work on this site with your account and your permissions.") ?></p>

		<?php
			$connector_fields = [
				__("Name") => $server_name,
				__("Server address") => $server_url
			];
		?>
		<div class="row g-3 mt-1">
			<div class="col-lg-7">
				<div class="card h-100">
					<div class="card-header">
						<ul class="nav nav-tabs card-header-tabs" role="tablist">
							<li class="nav-item">
								<button type="button" class="nav-link active" data-bs-toggle="tab" data-bs-target="#mcp-claude-app" role="tab"><?= __("Claude web and desktop app") ?></button>
							</li>
							<li class="nav-item">
								<button type="button" class="nav-link" data-bs-toggle="tab" data-bs-target="#mcp-claude-code" role="tab"><?= __("Claude Code (terminal)") ?></button>
							</li>
						</ul>
					</div>
					<div class="card-body tab-content">
						<div class="tab-pane fade show active" id="mcp-claude-app" role="tabpanel">
							<?php if(!$is_secure_url): ?>
								<div class="alert alert-warning"><?= __("This address is not HTTPS: Claude web and desktop app can't reach it. Claude Code works over HTTP only on localhost. Otherwise connect the site published with HTTPS.") ?></div>
							<?php endif; ?>
							<ol class="mcp-steps">
								<li><?= __("Open the settings of Claude and go to Connectors.") ?></li>
								<li><?= __("Choose Add custom connector.") ?></li>
								<li><?= __("Enter the name and the server address, then confirm.") ?></li>
								<li><?= __("Press Connect.") ?></li>
								<li><?= __("The browser opens: sign in with your credentials and authorize the access.") ?></li>
							</ol>
						</div>
						<div class="tab-pane fade" id="mcp-claude-code" role="tabpanel">
							<ol class="mcp-steps">
								<li>
									<?= __("Run this command in the terminal:") ?>
									<div class="input-group mt-2">
										<?= view("HTMLelements/input-text", [
											"attributes" => [
												"class" => "font-monospace",
												"value" => $terminal_command,
												"aria-label" => __("Command"),
												"readonly"
											]
										]) ?>
										<button type="button" class="btn btn-outline-secondary mcp-copy-button"><?= __("Copy") ?></button>
									</div>
								</li>
								<li><?= __("In Claude Code type /mcp, choose the server and then Authenticate.") ?></li>
								<li><?= __("The browser opens: sign in with your credentials and authorize the access.") ?></li>
							</ol>
						</div>
					</div>
				</div>
			</div>
			<div class="col-lg-5">
				<div class="card h-100">
					<div class="card-body">
						<h2 class="h6 mb-3"><?= __("Server details") ?></h2>
						<?php foreach($connector_fields as $field_label => $field_value): ?>
							<label class="d-block mt-3 mb-1"><?= $field_label ?></label>
							<div class="input-group">
								<?= view("HTMLelements/input-text", [
									"attributes" => [
										"class" => "font-monospace",
										"value" => $field_value,
										"aria-label" => $field_label,
										"readonly"
									]
								]) ?>
								<button type="button" class="btn btn-outline-secondary mcp-copy-button"><?= __("Copy") ?></button>
							</div>
						<?php endforeach; ?>
					</div>
				</div>
			</div>
		</div>

		<h2 class="h5 mt-4 mb-2"><?= __("Active connections") ?></h2>
		<?php if($connections->isEmpty()): ?>
			<p><?= $shows_all_connections ? __("No program is connected.") : __("No program is connected with your account.") ?></p>
		<?php else: ?>
			<?php
				$can_edit_users = \Auth::user()->can("users.edit");
				$connection_rows = [];
				foreach($connections as $connection) {
					$user_cell = htmlspecialchars($connection["user"]->username ?? $connection["user"]->email);
					if($can_edit_users) {
						$user_cell = '<a href="' . url("users.admin.edit", ["user_id" => $connection["user"]->id]) . '">' . $user_cell . '</a>';
					}
					//only the owner of a connection can revoke it
					$revoke_form = "";
					if($connection["user"]->id == \Auth::id()) {
						$revoke_form = '<form method="POST" action="' . url("mcp.admin.revoke") . '" class="mcp-revoke-form text-end">'
							. csrf_input()
							. '<input type="hidden" name="client_id" value="' . htmlspecialchars($connection["client_id"]) . '">'
							. '<button type="submit" class="btn btn-outline-danger btn-sm">' . __("Revoke") . '</button>'
							. '</form>';
					}
					$connection_rows[] = [
						htmlspecialchars($connection["name"]),
						$user_cell,
						htmlspecialchars($connection["last_used_at"]?->format("d/m/Y H:i") ?? ""),
						$revoke_form
					];
				}
			?>
			<?= view("HTMLelements/table", [
				"class" => "align-middle mb-0",
				"columns" => [
					__("Program"),
					__("User"),
					__("Last access"),
					'<div class="text-end">' . __("Actions") . '</div>'
				],
				"rows" => $connection_rows
			]) ?>
		<?php endif; ?>

		<h2 class="h5 mt-4 mb-2"><?= __("Available tools") ?></h2>
		<?php if(empty($tools)): ?>
			<p><?= __("Your permissions don't give access to any tool.") ?></p>
		<?php else: ?>
			<?php
				$tool_rows = [];
				foreach($tools as $tool) {
					$tool_rows[] = [
						"<code>" . htmlspecialchars($tool["name"]) . "</code>",
						htmlspecialchars($tool["description"])
					];
				}
			?>
			<?= view("HTMLelements/table", [
				"class" => "mb-0",
				"columns" => [
					__("Tool"),
					__("Description")
				],
				"rows" => $tool_rows
			]) ?>
		<?php endif; ?>
	</div>
<?php $this->stop_section() ?>

<?php $this->start_script() ?>
	<script>
		sjs.documentReady(function() {
			document.querySelectorAll(".mcp-copy-button").forEach(function(button) {
				button.addEventListener("click", function() {
					var field = button.closest(".input-group").querySelector("input");
					//the clipboard API is missing on pages without HTTPS
					if(navigator.clipboard) {
						navigator.clipboard.writeText(field.value);
					}
					else {
						field.select();
						document.execCommand("copy");
					}
					notify.success({
						title: "<?= __("Copied to the clipboard") ?>"
					});
				});
			});
			document.querySelectorAll(".mcp-revoke-form").forEach(function(form) {
				form.addEventListener("submit", function(event) {
					event.preventDefault();
					modal.confirm({
						confirm: function() {
							form.submit();
						}
					});
				});
			});
		});
	</script>
<?php $this->stop_script() ?>
