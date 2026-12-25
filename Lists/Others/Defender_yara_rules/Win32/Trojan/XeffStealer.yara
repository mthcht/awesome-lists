rule Trojan_Win32_XeffStealer_2147985324_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/XeffStealer!atmn"
        threat_id = "2147985324"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "XeffStealer"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "14"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "SELECT origin_url, username_value, password_value FROM logins" ascii //weight: 3
        $x_2_2 = "Login Data" ascii //weight: 2
        $x_2_3 = "\"passwords\":\"" ascii //weight: 2
        $x_2_4 = "YandexBrowser\\User Data" wide //weight: 2
        $x_2_5 = "BraveSoftware\\Brave-Browser\\User Data" wide //weight: 2
        $x_1_6 = "X-Panel-Key:" wide //weight: 1
        $x_1_7 = "X-Machine:" wide //weight: 1
        $x_1_8 = "SELECT * FROM AntiVirusProduct WHERE instanceGuid IS NOT NULL" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

