rule TrojanDownloader_Win32_CrutopPool_A_2147985568_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win32/CrutopPool.A"
        threat_id = "2147985568"
        type = "TrojanDownloader"
        platform = "Win32: Windows 32-bit platform"
        family = "CrutopPool"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "http://crutop.nu/index.php" ascii //weight: 1
        $x_1_2 = "http://crutop.ru/index.php" ascii //weight: 1
        $x_1_3 = "http://mazafaka.ru/index.php" ascii //weight: 1
        $x_1_4 = "http://color-bank.ru/index.php" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (2 of ($x*))
}

