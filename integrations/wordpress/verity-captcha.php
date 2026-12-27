<?php
/**
 * Plugin Name: Verity CAPTCHA
 * Description: Server-side Verity v3 verification for WordPress login, registration and comment forms.
 * Version: 3.0.0
 * License: MIT
 *
 * Configure in wp-config.php:
 *   define('VERITY_BASE_URL', 'https://captcha.example.com');
 *   define('VERITY_SITE_KEY', 'pub_...');
 *   define('VERITY_SECRET_KEY', 'vsk_...');
 *   define('VERITY_ACTION', 'wp_login'); // optional
 */
if (!defined('ABSPATH')) { exit; }

function verity_captcha_widget() {
    $base = rtrim(defined('VERITY_BASE_URL') ? VERITY_BASE_URL : '', '/');
    $key = defined('VERITY_SITE_KEY') ? VERITY_SITE_KEY : '';
    $action = defined('VERITY_ACTION') ? VERITY_ACTION : 'wp_login';
    if ($base === '' || $key === '') { return; }
    printf('<div class="verity-captcha" data-sitekey="%s" data-action="%s" data-api="%s"></div>',
        esc_attr($key), esc_attr($action), esc_attr($base));
    printf('<script src="%s/widget.js" defer onload="window.Verity&&Verity.render(document.querySelector(\'.verity-captcha\'),{sitekey:\'%s\',action:\'%s\',apiBase:\'%s\'})"></script>',
        esc_url($base), esc_js($key), esc_js($action), esc_js($base));
}

function verity_captcha_verify() {
    $token = isset($_POST['verity_token']) ? sanitize_text_field(wp_unslash($_POST['verity_token'])) : '';
    if ($token === '') { return false; }
    $base = rtrim(defined('VERITY_BASE_URL') ? VERITY_BASE_URL : '', '/');
    $secret = defined('VERITY_SECRET_KEY') ? VERITY_SECRET_KEY : '';
    $action = defined('VERITY_ACTION') ? VERITY_ACTION : 'wp_login';
    $resp = wp_remote_post($base . '/api/v1/siteverify', array(
        'timeout' => 5,
        'headers' => array('Content-Type' => 'application/json'),
        'body' => wp_json_encode(array(
            'secret' => $secret, 'response' => $token, 'action' => $action,
            'remoteip' => isset($_SERVER['REMOTE_ADDR']) ? $_SERVER['REMOTE_ADDR'] : '',
        )),
    ));
    if (is_wp_error($resp) || wp_remote_retrieve_response_code($resp) !== 200) { return false; }
    $body = json_decode(wp_remote_retrieve_body($resp), true);
    if (empty($body['success']) || (isset($body['access']) && $body['access'] === 'limited')) { return false; }
    $assurance = isset($body['assurance']) ? intval($body['assurance']) : 0;
    return $assurance >= 2; // require an interactive/policy token for wp-login.php
}

add_action('login_form', 'verity_captcha_widget');
add_action('register_form', 'verity_captcha_widget');
add_action('comment_form_after_fields', 'verity_captcha_widget');

add_filter('authenticate', function ($user, $username) {
    if ($username === '') { return $user; }
    if (!verity_captcha_verify()) { return new WP_Error('verity_required', __('Please complete the Verity verification.', 'verity')); }
    return $user;
}, 30, 2);
