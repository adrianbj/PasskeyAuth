<?php declare(strict_types=1);

namespace PasskeyAuth\Tests;

use PHPUnit\Framework\TestCase;
use PasskeyAuth\ReturnUrl;

final class ReturnUrlTest extends TestCase
{
    private const ADMIN = '/processwire/';

    public function testAdminPageWithQueryIsKept(): void
    {
        $this->assertSame(
            '/processwire/page/edit/?id=1234',
            ReturnUrl::within('/processwire/page/edit/?id=1234', self::ADMIN)
        );
    }

    public function testAdminRootIsKept(): void
    {
        $this->assertSame('/processwire/', ReturnUrl::within('/processwire/', self::ADMIN));
    }

    public function testSubdirectoryInstallIsKept(): void
    {
        $this->assertSame(
            '/site/admin/setup/field/edit?id=5',
            ReturnUrl::within('/site/admin/setup/field/edit?id=5', '/site/admin/')
        );
    }

    /** @dataProvider rejected */
    public function testRejected(mixed $raw): void
    {
        $this->assertSame('', ReturnUrl::within($raw, self::ADMIN));
    }

    public static function rejected(): array
    {
        return [
            'missing'              => [null],
            'not a string'         => [['/processwire/']],
            'empty'                => [''],
            'absolute url'         => ['https://evil.example/processwire/'],
            'protocol-relative'    => ['//evil.example/processwire/'],
            'backslash'            => ['/processwire/\\evil.example'],
            'control character'    => ["/processwire/\r\nX: y"],
            'dot segment'          => ['/processwire/../other/'],
            'encoded dot segment'  => ['/processwire/%2e%2e/other/'],
            'outside the admin'    => ['/about/'],
            'admin as a prefix'    => ['/processwire-old/page/'],
            'login page'           => ['/processwire/login/'],
            'logout'               => ['/processwire/login/logout/'],
            'login with query'     => ['/processwire/login/?id=5'],
            'login, no slash'      => ['/processwire/login'],
            'over-long'            => ['/processwire/?x=' . str_repeat('a', 2100)],
        ];
    }

    public function testEmptyAdminUrlRejectsEverything(): void
    {
        $this->assertSame('', ReturnUrl::within('/anything/', ''));
    }
}
