rule Trojan_Win32_VorishkaStealer_2147985321_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/VorishkaStealer!atmn"
        threat_id = "2147985321"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "VorishkaStealer"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "13"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "Start collect information to the folder:" ascii //weight: 3
        $x_3_2 = "File not sended: parametrs error" ascii //weight: 3
        $x_2_3 = "\\DiscordTokens.txt" ascii //weight: 2
        $x_2_4 = "\"app_bound_encrypted_key\":\"" ascii //weight: 2
        $x_2_5 = "\\Coinomi\\Coinomi\\wallets" ascii //weight: 2
        $x_1_6 = "& { try { Compress-Archive -Path '" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

