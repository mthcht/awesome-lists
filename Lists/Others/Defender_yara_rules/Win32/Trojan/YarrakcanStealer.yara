rule Trojan_Win32_YarrakcanStealer_2147984549_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/YarrakcanStealer!atmn"
        threat_id = "2147984549"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "YarrakcanStealer"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "14"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "YarrakcanStealer" ascii //weight: 3
        $x_2_2 = "YarrakcanStealer.pdb" ascii //weight: 2
        $x_3_3 = "7YarrakcanStealer.DiscordStealer+<CollectAllTokens>d__11" ascii //weight: 3
        $x_3_4 = "2YarrakcanStealer.Exfiltration+<ExfiltrateLogs>d__2" ascii //weight: 3
        $x_2_5 = "0YarrakcanStealer.SteamStealer+<SendSteamZip>d__2" ascii //weight: 2
        $x_2_6 = "steam_session.zip" wide //weight: 2
        $x_1_7 = "SELECT origin_url, username_value, password_value FROM logins" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_3_*) and 2 of ($x_2_*) and 1 of ($x_1_*))) or
            ((3 of ($x_3_*) and 3 of ($x_2_*))) or
            (all of ($x*))
        )
}

