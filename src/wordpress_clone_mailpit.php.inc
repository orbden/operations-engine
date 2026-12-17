// Use WordPress's normal MIME and attachment handling, including for WP-CLI.
// The SMTP transport can open only this clone's local Unix socket.
add_action('phpmailer_init', static function ($mailer) {
    require_once ABSPATH . WPINC . '/PHPMailer/SMTP.php';
    $mailer->isSMTP();
    $mailer->Host = 'localhost';
    $mailer->Port = 1025;
    $mailer->SMTPAuth = false;
    $mailer->SMTPAutoTLS = false;
    $mailer->SMTPSecure = '';
    $mailer->setSMTPInstance(new class extends \PHPMailer\PHPMailer\SMTP {
        protected function getSMTPConnection($host, $port = null, $timeout = 30, $options = []) {
            $socket = stream_socket_client('unix:///var/www/.orbden-mailpit/__SITE_KEY__/smtp.sock', $errno, $error, 5);
            if ($socket) {
                stream_set_timeout($socket, 10);
            }
            return $socket;
        }
    });
}, PHP_INT_MAX);
