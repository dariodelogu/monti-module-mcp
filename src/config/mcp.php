<?php
	return [
		/**
		 * Hosts of the AI clients trusted over https: only they can connect, apart from the programs on the computer of the user
		 */
		"redirect_hosts" => [
			"claude.ai",
			"claude.com"
		],

		/**
		 * Seconds an access token lasts
		 */
		"access_token_lifetime_seconds" => 3600,

		/**
		 * Days a refresh token lasts
		 */
		"refresh_token_lifetime_days" => 30,

		/**
		 * Seconds the metadata document of a client is kept before reading it again
		 */
		"client_document_lifetime_seconds" => 3600,

		/**
		 * Most bytes of the metadata document of a client. A bigger document is refused
		 */
		"client_document_max_bytes" => 65536
	];
