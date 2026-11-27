<?php
// Clean landing page for the Pillar integration fixture tree.
declare(strict_types=1);

$title = 'Alice — clean site';
$items = ['home', 'about', 'contact'];

function render_nav(array $items): string
{
    $out = '<nav><ul>';
    foreach ($items as $item) {
        $out .= '<li><a href="/' . rawurlencode($item) . '">' . htmlspecialchars($item) . '</a></li>';
    }
    return $out . '</ul></nav>';
}

echo '<!DOCTYPE html><html><head><title>' . htmlspecialchars($title) . '</title></head><body>';
echo render_nav($items);
echo '<h1>' . htmlspecialchars($title) . '</h1>';
echo '<p>Nothing to see here.</p>';
echo '</body></html>';
