<?php
/*
Plugin Name: Custom User SMS Verification
Description: SMS verification via Twilio Verify API. No code generation, no code storage — Twilio manages everything.
Version: 2.1
Author: Angelo Gabriel M. De Guzman
*/

if ( ! defined('ABSPATH') ) exit;

// ============================================================
// CREDENTIALS — Replace with your actual Twilio credentials
// or set as server environment variables (recommended)
// ============================================================
function cuev_twilio_sid()        { return getenv('TWILIO_ACCOUNT_SID')  ?: get_option('cuev_twilio_sid',        ''); }
function cuev_twilio_token()      { return getenv('TWILIO_AUTH_TOKEN')    ?: get_option('cuev_twilio_token',      ''); }
function cuev_twilio_verify_sid() { return getenv('TWILIO_VERIFY_SID')    ?: get_option('cuev_twilio_verify_sid', ''); }

// ============================================================
// BASIC HELPERS
// ============================================================
function cuev_set_verified( $uid, $state = 1, $src = 'manual' ) {
    $uid = (int) $uid;
    if ( $uid <= 0 ) return false;
    update_user_meta( $uid, 'cuev_is_verified', $state ? 1 : 0 );
    if ( $state ) {
        update_user_meta( $uid, 'cuev_verified_at',     time() );
        update_user_meta( $uid, 'cuev_verified_source', sanitize_text_field( $src ) );
    }
    return true;
}

function cuev_find_user_by_mixed( $n ) {
    $n = trim( (string) $n );
    if ( $n === '' ) return false;
    if ( is_numeric($n) ) if ( $u = get_user_by('ID', (int) $n) )  return $u;
    if ( is_email($n) )   if ( $u = get_user_by('email', $n) )      return $u;
    return get_user_by('login', $n);
}

function cuev_format_phone_e164( $phone ) {
    $phone = preg_replace('/[^0-9]/', '', $phone);
    if ( empty($phone) ) return false;
    if ( strlen($phone) === 10 )                                    return '+1' . $phone;
    if ( strlen($phone) === 11 && substr($phone,0,1) === '1' )     return '+' . $phone;
    if ( strlen($phone) > 11 )                                      return '+' . $phone;
    return '+1' . $phone;
}

function cuev_validate_phone( $phone ) {
    $f = cuev_format_phone_e164($phone);
    return $f && preg_match('/^\+[1-9]\d{6,14}$/', $f);
}

function cuev_current_user_is_verified() {
    if ( ! is_user_logged_in() ) return false;
    return (string) get_user_meta( get_current_user_id(), 'cuev_is_verified', true ) === '1';
}

// ============================================================
// SESSION / TRANSIENT HELPERS
// ============================================================
function cuev_get_session_token() {
    if ( !empty($_COOKIE['cuev_session']) ) {
        return sanitize_text_field($_COOKIE['cuev_session']);
    }
    $token = bin2hex(random_bytes(16));
    setcookie('cuev_session', $token, [
        'expires'  => time() + 1800,
        'path'     => '/',
        'secure'   => is_ssl(),
        'httponly' => true,
        'samesite' => 'Strict',
    ]);
    $_COOKIE['cuev_session'] = $token;
    return $token;
}

function cuev_store_pending_phone( $phone ) {
    $hash = md5(cuev_get_session_token());
    set_transient('cuev_pending_phone_' . $hash, $phone, 1800);
}

function cuev_get_pending_phone() {
    if ( empty($_COOKIE['cuev_session']) ) return '';
    return (string) get_transient('cuev_pending_phone_' . md5(sanitize_text_field($_COOKIE['cuev_session'])));
}

function cuev_store_verified_flag() {
    $hash = md5(cuev_get_session_token());
    set_transient('cuev_phone_verified_' . $hash, 1, 1800);
}

function cuev_get_verified_flag() {
    if ( empty($_COOKIE['cuev_session']) ) return false;
    return (bool) get_transient('cuev_phone_verified_' . md5(sanitize_text_field($_COOKIE['cuev_session'])));
}

function cuev_clear_session_transients() {
    if ( empty($_COOKIE['cuev_session']) ) return;
    $hash = md5(sanitize_text_field($_COOKIE['cuev_session']));
    delete_transient('cuev_pending_phone_' . $hash);
    delete_transient('cuev_phone_verified_' . $hash);
}

// ============================================================
// TWILIO VERIFY — SEND & CHECK
// Full implementation available in the complete plugin source.
// Credentials are managed via environment variables or admin settings.
// ============================================================
// cuev_verify_send( $phone, &$error )
// cuev_verify_check( $phone, $code, &$error )
// See full plugin source for complete Twilio API integration.

// ============================================================
// HOOKS
// ============================================================
add_action('wp_ajax_cuev_send_verification_code',        'cuev_ajax_send_code');
add_action('wp_ajax_nopriv_cuev_send_verification_code', 'cuev_ajax_send_code');
add_action('wp_ajax_cuev_check_verification_code',        'cuev_ajax_check_code');
add_action('wp_ajax_nopriv_cuev_check_verification_code', 'cuev_ajax_check_code');
add_action('wp_footer', 'cuev_inject_otp_section', 1);
add_action('admin_menu', function() {
    add_users_page('SMS Verification', 'SMS Verification', 'manage_options', 'cuev-settings', 'cuev_settings_page');
});
add_action('cuev_batch_verify_event', function($page) {
    $users = get_users(['number' => 100, 'paged' => $page, 'fields' => 'ID']);
    foreach ($users as $uid) cuev_set_verified((int)$uid, 1, 'batch');
    if ( count($users) === 100 ) {
        wp_schedule_single_event(time() + 5, 'cuev_batch_verify_event', [$page + 1]);
    }
});
