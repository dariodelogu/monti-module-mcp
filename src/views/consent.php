<?php
	\Document::get()->title = __("Authorize access");
	$this->parent(view("html"));
?>

<?php $this->start_section("body") ?>
	<main class="container py-5">
		<div class="row">
			<section class="col-sm-8 col-md-6 col-lg-5 m-auto">
				<div class="card shadow-sm">
					<div class="card-body p-4">
						<h1 class="h4 mb-3"><?= __("Authorize access") ?></h1>
						<p><strong><?= htmlspecialchars($client->name) ?></strong> <?= __("is asking to act on this site with your account:") ?> <strong><?= htmlspecialchars($user->username ?? $user->email) ?></strong></p>
						<p><?= __("The answer will be sent to:") ?> <code><?= htmlspecialchars($redirect_host) ?></code></p>
						<p><?= __("It will be able to do everything your permissions allow. Authorize it only if you started this connection.") ?></p>
						<?php if($is_local_redirect): ?>
							<div class="alert alert-warning"><?= __("The program runs on your computer, so its name can't be verified. Authorize only if you have just started the connection.") ?></div>
						<?php endif; ?>
						<form method="POST" action="<?= url("mcp.oauth.consent") ?>" class="d-flex gap-2">
							<?= csrf_input() ?>
							<?php foreach($parameters as $name => $value): ?>
								<input type="hidden" name="<?= htmlspecialchars($name) ?>" value="<?= htmlspecialchars($value) ?>">
							<?php endforeach; ?>
							<button type="submit" class="btn btn-primary" name="decision" value="allow"><?= __("Authorize") ?></button>
							<button type="submit" class="btn btn-outline-secondary" name="decision" value="deny"><?= __("Deny") ?></button>
						</form>
					</div>
				</div>
			</section>
		</div>
	</main>
<?php $this->stop_section() ?>
