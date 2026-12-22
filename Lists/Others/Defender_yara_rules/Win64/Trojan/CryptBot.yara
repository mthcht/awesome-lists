rule Trojan_Win64_CryptBot_LR_2147984251_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/CryptBot.LR!MTB"
        threat_id = "2147984251"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "CryptBot"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "55"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "-[ + ] Key blob length before system decrypt:" ascii //weight: 1
        $x_2_2 = "([ + ] First 16 bytes of key blob (hex):" ascii //weight: 2
        $x_3_3 = ",[ + ] DPAPI user decrypt succeeded, length:" ascii //weight: 3
        $x_4_4 = "-[ + ] First 16 bytes of user decrypted data:" ascii //weight: 4
        $x_5_5 = "SELECT host_key, name, path, expires_utc, is_secure, is_httponly, encrypted_value FROM cookies" ascii //weight: 5
        $x_6_6 = "[ + ] Cookie stats: Total=" ascii //weight: 6
        $x_7_7 = "[DEBUG] Starting discord_simple_steal..." ascii //weight: 7
        $x_8_8 = "%[ + ] Failed to decrypt cookie: host=" ascii //weight: 8
        $x_9_9 = "Failed to execute netsh wlan show profilesWifiWifi_Passwords.txt=== Wifi Passwords ===" ascii //weight: 9
        $x_10_10 = "arp_tableArp_Table.txt" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_CryptBot_MK_2147985033_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/CryptBot.MK!MTB"
        threat_id = "2147985033"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "CryptBot"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_15_1 = "Task Manager + Regedit acildi" ascii //weight: 15
        $x_10_2 = "Task Manager + Regedit kilitlendi" ascii //weight: 10
        $x_5_3 = "inject: discord bulunamadi" ascii //weight: 5
        $x_3_4 = "discord injected" ascii //weight: 3
        $x_2_5 = "keylog hook failed" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

