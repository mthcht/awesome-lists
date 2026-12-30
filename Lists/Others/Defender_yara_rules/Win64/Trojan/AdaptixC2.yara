rule Trojan_Win64_AdaptixC2_AHC_2147961567_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/AdaptixC2.AHC!MTB"
        threat_id = "2147961567"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "AdaptixC2"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 d3 ef 8d 48 ?? 41 29 f8 44 31 c1 0f b6 c9 66 89 4c 45 00 48 83 c0 ?? 48 83 f8 ?? 75}  //weight: 30, accuracy: Low
        $x_20_2 = {89 d1 8d 50 [0-4] 31 ca 0f b6 d2 66 41 89 14 ?? 48 83 c0 ?? 48 83 f8}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_AdaptixC2_SXA_2147961638_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/AdaptixC2.SXA!MTB"
        threat_id = "2147961638"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "AdaptixC2"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {ff c0 89 44 24 ?? 83 7c 24 ?? 10 7d 26 e8 ?? ?? ?? ?? 33 d2 b9 00 01 00 00 f7 f1 8b c2 48 63 4c 24}  //weight: 20, accuracy: Low
        $x_10_2 = {8b c1 88 44 24 ?? 0f b6 44 24 ?? d0 e0 88 44 24 ?? 48 8b 84 24 ?? ?? ?? ?? 48 8b 00 0f b6 4c 24}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_AdaptixC2_MX_2147968384_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/AdaptixC2.MX!MTB"
        threat_id = "2147968384"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "AdaptixC2"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {75 20 83 b8 84 00 00 00 0e 76 17 44 8b 88 f8 00 00 00 31 c9 45 85 c9 0f 95 c1 0f 1f 84 00 00 00 00 00 48 8b 05 f9 be 0e 00}  //weight: 1, accuracy: High
        $x_1_2 = {74 42 48 8d 15 cd f2 ff ff b9 01 00 00 00 ff d0 48 89 05 b7 40 0f 00 48 83 c4 38 c3 66 2e 0f 1f 84 00 00 00 00 00 48 8b 0d a1 40 0f 00 48 85 c9 0f 84 d1 fe ff ff 48 8b 05 81 40 0f 00 48 85 c0 74 02 ff d0}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_AdaptixC2_DMX_2147969391_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/AdaptixC2.DMX!MTB"
        threat_id = "2147969391"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "AdaptixC2"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 8b 45 10 44 89 4c 24 28 31 d2 48 8b 48 18 48 8b 03 ff 90 20 01 00 00 44 8b 4c 24 28 48 85 c0 49 89 c2 0f 84 7b 01 00 00}  //weight: 1, accuracy: High
        $x_1_2 = "Z11GetVersionsv" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_AdaptixC2_RS_2147972398_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/AdaptixC2.RS!MTB"
        threat_id = "2147972398"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "AdaptixC2"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "DLL notification callbacks removed (EDR blinded)" ascii //weight: 1
        $x_1_2 = "AMSI bypass failed: amsi.dll not loaded" ascii //weight: 1
        $x_1_3 = "Classic injection succeeded into" ascii //weight: 1
        $x_1_4 = "Primary persistence established (Registry)" ascii //weight: 1
        $x_1_5 = "Kill360Processes: Finished" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_AdaptixC2_ARA_2147974092_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/AdaptixC2.ARA!MTB"
        threat_id = "2147974092"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "AdaptixC2"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_6_1 = "%s\\svchost_%d.exe" ascii //weight: 6
        $x_2_2 = {c7 44 24 28 00 00 00 08 c7 44 24 20 00 00 00 00 ff 15}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_AdaptixC2_MK_2147975890_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/AdaptixC2.MK!MTB"
        threat_id = "2147975890"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "AdaptixC2"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_35_1 = {48 01 cd 8b 85 ?? ?? ?? ?? 49 89 c3 48 01 c8 44 8b 50 20 8b 70 24 8b 58 1c 8b 40 18 49 01 ca 48 01 ce 4d 8d 2c 82}  //weight: 35, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_AdaptixC2_BO_2147978184_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/AdaptixC2.BO!MTB"
        threat_id = "2147978184"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "AdaptixC2"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {48 89 c8 49 f7 e1 48 89 d0 48 83 e2 fc 48 c1 e8 02 48 01 c2 48 89 c8 48 29 d0 41 0f b6 04 03 41 32 04 0a 41 88 04 08 48 83 c1 01 48 83 f9 0e 75}  //weight: 5, accuracy: High
        $x_1_2 = "persisted via service" ascii //weight: 1
        $x_1_3 = "persisted via run key" ascii //weight: 1
        $x_1_4 = "/bin/bash" ascii //weight: 1
        $x_1_5 = "/cagent/" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_AdaptixC2_C_2147978622_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/AdaptixC2.C!MTB"
        threat_id = "2147978622"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "AdaptixC2"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "generateImplantUUID" ascii //weight: 5
        $x_5_2 = "isAdminProcess" ascii //weight: 5
        $x_5_3 = "taskShell" ascii //weight: 5
        $x_5_4 = "taskScreenshot" ascii //weight: 5
        $x_5_5 = "taskLoadAssembly" ascii //weight: 5
        $x_5_6 = "taskSelfDelete" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_AdaptixC2_KK_2147979616_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/AdaptixC2.KK!MTB"
        threat_id = "2147979616"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "AdaptixC2"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {41 8d 52 01 89 d0 c1 f8 1f c1 e8 18 01 c2 0f b6 d2 29 c2 41 89 d2 48 63 d2 4c 01 c2 0f b6 1a 0f b6 c3 44 01 d8 41 89 c3 41 c1 fb 1f 41 c1 eb 18 44 01 d8 0f b6 c0 44 29 d8 41 89 c3 48 98 4c 01 c0 0f b6 30 40 88 32 88 18 02 1a 0f b6 db 41 0f b6 04 18 41 30 01 49 83 c1 01 49 39 c9}  //weight: 20, accuracy: High
        $x_10_2 = {c6 44 24 43 41 c6 44 24 44 64 c6 44 24 45 76 c6 44 24 46 61 c6 44 24 47 70 c6 44 24 48 69 c6 44 24 49 33 c6 44 24 4a 32 c6 44 24 4b 2e c6 44 24 4c 64 c6 44 24 4d 6c c6 44 24 4e 6c}  //weight: 10, accuracy: High
        $x_5_3 = {8b 10 44 31 f2 89 10 48 83 c0 04 4c 39 e8}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_AdaptixC2_EX_2147984381_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/AdaptixC2.EX!MTB"
        threat_id = "2147984381"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "AdaptixC2"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {44 39 ce 7e 3d 8d 47 01 99 f7 fb 4c 63 d2 4c 89 d7 4d 01 c2 41 0f b6 02 89 c1 01 e8 99 f7 fb 48 63 c2 48 89 c5 4c 01 c0 8a 10 41 88 12 88 08 41 02 0a 0f b6 c9 41 8a 04 08 43 30 04 0b 49 ff c1}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_AdaptixC2_PA_2147985543_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/AdaptixC2.PA!MTB"
        threat_id = "2147985543"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "AdaptixC2"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {44 0f b6 c7 42 8a 84 04 98 00 00 00 4c 89 c7 01 c1 44 0f b6 c9 46 8a 94 0c 98 00 00 00 4c 89 c9 46 88 94 04 98 00 00 00 42 88 84 0c 98 00 00 00 42 02 84 04 98 00 00 00 0f b6 c0 8a 84 04 98 00 00 00 30 44 15 00 48 ff c2 39 f2 72}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

