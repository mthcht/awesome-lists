rule Trojan_Win32_RailwayRAT_2147985307_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/RailwayRAT!atmn"
        threat_id = "2147985307"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "RailwayRAT"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "28"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "WARN: c2 registration failed, continuing with Discord bot only" ascii //weight: 3
        $x_3_2 = "autosteal: sending screenshot..." ascii //weight: 3
        $x_3_3 = "autosteal: browser steal..." ascii //weight: 3
        $x_2_4 = "/api/v1/register" ascii //weight: 2
        $x_2_5 = "/api/v1/beacon" ascii //weight: 2
        $x_2_6 = "WiFi Passwords" ascii //weight: 2
        $x_2_7 = "wifi_passwords.txt" ascii //weight: 2
        $x_2_8 = "wallets" ascii //weight: 2
        $x_2_9 = "periodic loot re-collection..." ascii //weight: 2
        $x_3_10 = "Reverse shell started to" ascii //weight: 3
        $x_2_11 = "screenshot.jpg" ascii //weight: 2
        $x_2_12 = "desktop.jpg" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

