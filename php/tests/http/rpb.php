<?php

// the app for the PHP >= 8.4 request_parse_body() test: no XDefend code (php/prepend.php runs first)
header('Content-Type: application/json');
$input = file_get_contents('php://input');
echo json_encode(['input' => $input, 'rpb' => function_exists('request_parse_body') ? request_parse_body()[0] : null]);
