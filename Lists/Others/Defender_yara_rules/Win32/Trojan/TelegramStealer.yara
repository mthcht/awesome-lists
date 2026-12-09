rule Trojan_Win32_TelegramStealer_2147983767_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/TelegramStealer!atmn"
        threat_id = "2147983767"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "TelegramStealer"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "17"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "SELECT origin_url,username_value,password_value FROM logins" ascii //weight: 3
        $x_3_2 = "browser %s: legacy=%d v20=%d" ascii //weight: 3
        $x_2_3 = "Passwords\\Browser.txt" ascii //weight: 2
        $x_2_4 = "%slg_%lu.db" ascii //weight: 2
        $x_2_5 = "%sck_%lu.db" ascii //weight: 2
        $x_3_6 = "/bot%s/sendDocument" ascii //weight: 3
        $x_2_7 = "Steal-%s-%s-%s.zip" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

