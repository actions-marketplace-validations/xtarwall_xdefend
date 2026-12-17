<?php

// the app for the auto_prepend_file test: no XDefend code at all (php/prepend.php runs first)
header('X-XDefend-Rule: ' . (class_exists('XDefend\\Globals', false) ? (\XDefend\Globals::$last['rule'] ?? '-') : 'not-loaded'));
echo 'app';
