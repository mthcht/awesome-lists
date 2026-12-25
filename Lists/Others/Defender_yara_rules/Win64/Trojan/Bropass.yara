rule Trojan_Win64_Bropass_2147985335_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Bropass!atmn"
        threat_id = "2147985335"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Bropass"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "Local\\MicrosoftEdgeUpdateWatchdog" ascii //weight: 3
        $x_3_2 = "arm: OpenProcess err=" ascii //weight: 3
        $x_2_3 = "SELECT origin_url, username_value, password_value FROM logins" ascii //weight: 2
        $x_2_4 = "MicrosoftEdgeUpdate.old.exe" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

