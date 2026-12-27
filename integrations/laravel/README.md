# Laravel middleware

Copy `VerityMiddleware.php` to `app/Http/Middleware/`, register it as `verity`, and configure:

```php
// config/services.php
'verity' => [
    'base_url' => env('VERITY_BASE_URL'),
    'secret_key' => env('VERITY_SECRET_KEY'),
    'min_assurance' => 2,
],
```

Render the widget in Blade with `action: 'login'`, verify it sends `verity_token`
with the form, and enforce assurance >= 2 for sensitive routes. No ECC/passkey
auth is required; pair with the `examples/step-up` PQ step-up pattern when a
second factor is needed.
