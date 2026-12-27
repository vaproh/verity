<?php
// Laravel middleware for Verity v3. Register in app/Http/Kernel.php:
//   'verity' => \App\Http\Middleware\VerityMiddleware::class,
// and protect routes with ->middleware('verity:login').
namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;

class VerityMiddleware
{
    public function handle(Request $request, Closure $next, string $action = 'form')
    {
        $token = $request->input('verity_token', '');
        if (!is_string($token) || $token === '') {
            return response()->json(['error' => 'verification_required'], 403);
        }
        $base = rtrim((string) config('services.verity.base_url'), '/');
        $ch = curl_init($base . '/api/v1/siteverify');
        curl_setopt_array($ch, [
            CURLOPT_POST => true,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 5,
            CURLOPT_HTTPHEADER => ['Content-Type: application/json'],
            CURLOPT_POSTFIELDS => json_encode([
                'secret' => config('services.verity.secret_key'),
                'response' => $token,
                'action' => $action,
                'remoteip' => $request->ip(),
            ]),
        ]);
        $raw = curl_exec($ch);
        $status = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);
        $body = is_string($raw) ? json_decode($raw, true) : null;
        if ($status !== 200 || empty($body['success'])) {
            return response()->json(['error' => 'verification_failed'], 403);
        }
        if (isset($body['access']) && $body['access'] === 'limited') {
            return response()->json(['error' => 'limited_access'], 403);
        }
        if ((int) ($body['assurance'] ?? 0) < (int) config('services.verity.min_assurance', 2)) {
            return response()->json(['error' => 'insufficient_assurance'], 403);
        }
        return $next($request);
    }
}
