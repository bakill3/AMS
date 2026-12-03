<?php

/**
 * AMS privacy relay: a single file, no database, no dependencies beyond ext-curl.
 *
 * Browsers send it sealed-sender posts that are already encrypted to their home
 * server's relay key. The relay forwards the blob to that server and returns the
 * server's (also sealed) answer. It sees who is talking to which server and when; it
 * cannot read the request, learn which group it is for, or tell whether the server
 * accepted it. The server, in turn, sees this relay's address instead of the browser's.
 *
 * Run it somewhere the home server's operator does not control:
 *
 *   RELAY_TARGETS=https://chat.example.org php -S 0.0.0.0:8092 relay/index.php
 *
 * RELAY_TARGETS lists the origins this relay forwards to, comma-separated, so it is not
 * an open proxy. An entry may map a public origin to the address the relay should use
 * for it (handy inside Docker): `http://localhost:8080=http://proxy`.
 */

declare(strict_types=1);

const MAX_BODY = 1_048_576 * 4 / 3 + 4096;

$targets = [];
foreach (explode(',', (string) getenv('RELAY_TARGETS')) as $entry) {
    $entry = trim($entry);
    if ($entry === '') {
        continue;
    }
    [$public, $internal] = array_pad(explode('=', $entry, 2), 2, null);
    $public = rtrim($public, '/');
    $targets[$public] = rtrim($internal ?? $public, '/');
}

header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: POST, GET, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type');
header('Access-Control-Max-Age: 86400');
header('Cache-Control: no-store');
header('Referrer-Policy: no-referrer');
header('X-Content-Type-Options: nosniff');

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
if ($method === 'OPTIONS') {
    http_response_code(204);
    exit;
}

/** @param array<string, mixed> $body */
function reply(int $status, array $body): never
{
    http_response_code($status);
    header('Content-Type: application/json');
    echo json_encode($body);
    exit;
}

if ($method === 'GET') {
    reply(200, ['relay' => 'ams', 'targets' => array_keys($targets)]);
}
if ($method !== 'POST') {
    reply(405, ['error' => 'POST a sealed request.']);
}

$raw = file_get_contents('php://input', false, null, 0, (int) MAX_BODY + 1);
if ($raw === false || strlen($raw) > MAX_BODY) {
    reply(413, ['error' => 'Request too large.']);
}
$request = json_decode($raw, true);
$target = is_array($request) && is_string($request['target'] ?? null) ? rtrim($request['target'], '/') : null;
$sealed = is_array($request) && is_string($request['sealed'] ?? null) ? $request['sealed'] : null;
if ($target === null || $sealed === null || $sealed === '' || !isset($targets[$target])) {
    reply($target !== null && !isset($targets[$target]) ? 403 : 422, ['error' => 'Send {target, sealed} for a server this relay forwards to.']);
}

// Forward only the blob. No client address, no cookies, no identifying headers.
$ch = curl_init($targets[$target] . '/api/relay/inbox');
curl_setopt_array($ch, [
    CURLOPT_POST => true,
    CURLOPT_POSTFIELDS => json_encode(['sealed' => $sealed]),
    CURLOPT_HTTPHEADER => ['Content-Type: application/json', 'Accept: application/json', 'User-Agent: ams-relay'],
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_CONNECTTIMEOUT => 5,
    CURLOPT_TIMEOUT => 15,
    CURLOPT_FOLLOWLOCATION => false,
]);
$answer = curl_exec($ch);
$status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
curl_close($ch);

if (!is_string($answer) || $status === 0) {
    reply(502, ['error' => 'The server behind this relay did not answer.']);
}
$decoded = json_decode($answer, true);
if ($status !== 200 || !is_array($decoded) || !is_string($decoded['sealed'] ?? null)) {
    // The server refused before opening the box (rate limit, size, bad seal). Pass that on.
    reply($status === 200 ? 502 : $status, ['error' => is_array($decoded) && is_string($decoded['error'] ?? null) ? $decoded['error'] : 'Relay failed.']);
}
reply(200, ['sealed' => $decoded['sealed']]);
