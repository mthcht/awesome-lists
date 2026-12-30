rule Trojan_Win32_Remus_YDQ_2147985229_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Remus.YDQ!MTB"
        threat_id = "2147985229"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {49 8b 14 c0 48 ff c0 48 8b 4c 24 08 48 33 d1 48 89 54 24 08 48 83 f8 2e 75 e6}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Remus_YDQ_2147985229_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Remus.YDQ!MTB"
        threat_id = "2147985229"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {44 88 04 30 48 ff c3 48 81 fb ?? ?? ?? ?? 7d 17 48 8b 34 da 44 0f b6 04 0b 48 81 fe}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Remus_YDY_2147985230_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Remus.YDY!MTB"
        threat_id = "2147985230"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "61"
        strings_accuracy = "High"
    strings:
        $x_50_1 = "cryp_core\\src\\trailer.rs" ascii //weight: 50
        $x_1_2 = "runaselevate:" ascii //weight: 1
        $x_1_3 = "UAC cancelledelevate: already elevated" ascii //weight: 1
        $x_1_4 = "VMWARE" ascii //weight: 1
        $x_1_5 = "VBOX" ascii //weight: 1
        $x_1_6 = "VIRTUALBOX" ascii //weight: 1
        $x_1_7 = "XENBOCHSK" ascii //weight: 1
        $x_1_8 = "CRYP_NO_ELEVATE" ascii //weight: 1
        $x_1_9 = "CRYP_HDR_WIPE" ascii //weight: 1
        $x_1_10 = "CRYP_NO_ANTIVMstartread_file" ascii //weight: 1
        $x_1_11 = "stream decrypt" ascii //weight: 1
        $x_1_12 = "suspendedwipe payload" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Remus_YDM_2147985231_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Remus.YDM!MTB"
        threat_id = "2147985231"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "61"
        strings_accuracy = "Low"
    strings:
        $x_50_1 = {8b 4c 95 8b 8b 44 95 87 81 c1 d5 72 2f a4 33 c8 89 4c 95 87}  //weight: 50, accuracy: High
        $x_11_2 = {31 ac b2 5c c7 45 ?? e3 10 c7 88 c7 45 ?? 9c e1 47 d6 c7 45 ?? d8 26 9d 02}  //weight: 11, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Remus_YNY_2147985232_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Remus.YNY!MTB"
        threat_id = "2147985232"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Remus"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {0f b6 14 01 c0 c2 05 88 14 08 48 ff c1 66 90 48 81 f9}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

