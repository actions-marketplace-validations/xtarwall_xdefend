<?php

// a page that leaks the tripwire test marker (TripwireTest: prepend.php with XDEFEND_TRIPWIRE_MARKERS[_FILE])
header('Content-Type: application/json');
header('X-Secret: 1');
echo json_encode(['apiKey' => 'CANARY_7f3a9b2c4d', 'rows' => 9999]);
