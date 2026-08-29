<?php
function shop_products(): array
{
    return [
        1 => ['name' => '3D Voice Assistants', 'image' => '12.jpg', 'price' => '$9.15', 'stars' => 3, 'description' => 'A pocket-sized voice assistant with a remarkably large personality.'],
        2 => ['name' => 'Your Virtual Journey Starts Here', 'image' => '18.jpg', 'price' => '$44.36', 'stars' => 1, 'description' => 'Bring an imaginative destination into your everyday routine.'],
        3 => ['name' => 'Sprout More Brain Power', 'image' => '23.jpg', 'price' => '$82.17', 'stars' => 2, 'description' => 'A healthy addition to any desk, kitchen, or carefully curated shopping basket.'],
        4 => ['name' => 'Portable Hat', 'image' => '24.jpg', 'price' => '$43.22', 'stars' => 4, 'description' => 'A wonderfully impractical hat for everyday adventures.'],
    ];
}

function shop_stars(int $filled): string
{
    return str_repeat('★', $filled) . '<span class="empty">' . str_repeat('★', 5 - $filled) . '</span>';
}
