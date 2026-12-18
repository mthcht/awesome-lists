rule Trojan_Win32_Mekotio_RS_2147837260_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mekotio.RS!MTB"
        threat_id = "2147837260"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mekotio"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "uabk609421n0psze4831" ascii //weight: 1
        $x_1_2 = "gtj24r7ktl470" ascii //weight: 1
        $x_1_3 = "WinHttpGetIEProxyConfigForCurrentUser" ascii //weight: 1
        $x_1_4 = "themida" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mekotio_YAA_2147902522_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mekotio.YAA!MTB"
        threat_id = "2147902522"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mekotio"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "dbkFCallWrapperAddr" ascii //weight: 1
        $x_1_2 = "__dbk_fcall_wrapper" ascii //weight: 1
        $x_1_3 = "TMethodImplementationIntercept" ascii //weight: 1
        $x_1_4 = {48 40 33 da 03 c9 66 0f a3 c1 13 f2 0f c8 ff e6}  //weight: 1, accuracy: High
        $x_1_5 = {32 c3 c1 c1 ba 66 0b c9 66 0f a3 c9 d0 c8 66 0f ab c9 fe c1 66 ff c9 32 c1 66 81 e9 92 b2 66 d3 c9 fe c8 2b c9 34 1d c1 e1 92 c0 e1 63 d0 c8 32 d8 66 23 c9}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mekotio_GK_2147981907_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mekotio.GK!MTB"
        threat_id = "2147981907"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mekotio"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {c1 ea 08 66 81 44 24 ?? 22 3a 33 d3 66 81 74 24 ?? 87 2d f7 1c 24 40}  //weight: 5, accuracy: Low
        $x_5_2 = {d0 c2 80 c2 a4 58 d0 c2 32 da 03 d4 89 8c 82 ?? ?? ?? ?? ff e7 8b 06 81 c6 04 00 00 00 33 c3}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mekotio_GR_2147983723_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mekotio.GR!MTB"
        threat_id = "2147983723"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mekotio"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {32 cb 8b 5d d8 88 0c 1f 8a 04 95 ?? ?? ?? ?? 32 c1 88 04 1f 8a 0c 95 ?? ?? ?? ?? 32 c8 88 0c 1f 8a 1c 95 ?? ?? ?? ?? 32 d9 8b 4d d8 88 1c 0f}  //weight: 10, accuracy: Low
        $x_10_2 = {0f 1f 84 00 00 00 00 00 0f b6 96 ?? ?? ?? ?? 46 8a 04 95 ?? ?? ?? ?? 32 c3 8b 5d d8 88 04 0f 8a 0c 95 ?? ?? ?? ?? 32 c8 88 0c 1f 8a 04 95 ?? ?? ?? ?? 32 c1 8b cb 88 04 0f 8a 1c 95 ?? ?? ?? ?? 32 d8 88 1c 0f 83 fe 08}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mekotio_GS_2147984666_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mekotio.GS!MTB"
        threat_id = "2147984666"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mekotio"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {f7 ea c1 fa 04 8b c2 c1 e8 1f 03 c2 8b 55 e4 0f be c0 8a ca 6b c0 31 2a c8 80 c1 37 32 4c 15 c0 88 4c 15 c0 42 89 55 e4 83 fa 0d 7c}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

