rule Trojan_MSIL_PureRat_AB_2147963138_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/PureRat.AB!MTB"
        threat_id = "2147963138"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "PureRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {38 a6 ff ff ff 00 11 11 11 00 6f ?? 00 00 0a 17 73 0b 00 00 0a 13 02 38 00 00 00 00 00 11 02 02 16 02 8e 69 6f ?? 00 00 0a 38 2e 00 00 00 38 09 00 00 00 20 00 00 00 00 fe 0e 0e 00 fe 0c 0e 00 45 01 00 00 00 4c 00 00 00 fe 0c 0e 00 20 dc 03 00 00 3b e5 ff ff ff 38 39 00 00 00 11 02 6f ?? 00 00 0a 38 00 00 00 00 11 11 6f ?? 00 00 0a 73 0f 00 00 0a 13 03 20 04 00 00 00 7e 4d 00 00 04 7b 47 00 00 04 3a b6 ff ff ff 26 20}  //weight: 6, accuracy: Low
        $x_2_2 = "FromBase64String" ascii //weight: 2
        $x_2_3 = "TripleDESCryptoServiceProvider" ascii //weight: 2
        $x_2_4 = "GZipStream" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_PureRat_AC_2147963631_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/PureRat.AC!MTB"
        threat_id = "2147963631"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "PureRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {11 02 11 00 6f ?? 00 00 0a 38 00 00 00 00 73 0c 00 00 0a 13 03 38 0e 00 00 00 11 02 11 0a 6f ?? 00 00 0a 38 d8 ff ff ff 00 11 03 11 02 6f ?? 00 00 0a 17 73 0f 00 00 0a 13 08 38 00 00 00 00 00 11 08 02 16 02 8e 69 6f ?? 00 00 0a 38 3c 00 00 00 38 09 00 00 00 20 00 00 00 00 fe 0e 04 00 fe 0c}  //weight: 6, accuracy: Low
        $x_2_2 = "FromBase64String" ascii //weight: 2
        $x_2_3 = "TripleDESCryptoServiceProvider" ascii //weight: 2
        $x_2_4 = "GZipStream" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_PureRat_AD_2147963725_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/PureRat.AD!MTB"
        threat_id = "2147963725"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "PureRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {38 00 00 00 00 11 02 11 00 6f ?? 00 00 0a 38 00 00 00 00 11 02 11 01 6f ?? 00 00 0a 38 00 00 00 00 11 02 6f ?? 00 00 0a 13 03 38 00 00 00 00 00 02 73 09 00 00 0a 13 0a 38 00 00 00 00 00 11 0a 11 03 16 73 17 00 00 0a 13 05 38 00 00 00 00 00 73 0a 00 00 0a 13 06 38 00 00 00 00 00 11 05 11 06 6f ?? 00 00 0a 38 00 00 00 00 11 06}  //weight: 6, accuracy: Low
        $x_2_2 = "FromBase64String" ascii //weight: 2
        $x_2_3 = "System.Reflection" ascii //weight: 2
        $x_2_4 = "GZipStream" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_PureRat_AE_2147965237_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/PureRat.AE!MTB"
        threat_id = "2147965237"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "PureRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "<Module>{0b959ac9-c472-407b-870f-6b1a5d3e1db2}" ascii //weight: 2
        $x_2_2 = "ProtoBuf.Serializers.IProtoTypeSerializer.HasCallbacks" ascii //weight: 2
        $x_2_3 = "System.Reflection" ascii //weight: 2
        $x_2_4 = "PureHVNC_Lib.Networking" ascii //weight: 2
        $x_1_5 = "FromBase64String" ascii //weight: 1
        $x_1_6 = "Microsoft.CodeAnalysis" ascii //weight: 1
        $x_1_7 = "WritePacked" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_PureRat_AF_2147965240_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/PureRat.AF!MTB"
        threat_id = "2147965240"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "PureRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "<Module>{09D611C0-FB7B-E958-B628-0ADDCF2E3E7D}" ascii //weight: 2
        $x_2_2 = "ProtoBuf.Serializers.IProtoTypeSerializer.HasCallbacks" ascii //weight: 2
        $x_2_3 = "System.Reflection" ascii //weight: 2
        $x_2_4 = "PureHVNC_Lib.Logging" ascii //weight: 2
        $x_1_5 = "FromBase64String" ascii //weight: 1
        $x_1_6 = "Microsoft.CodeAnalysis" ascii //weight: 1
        $x_1_7 = "WritePacked" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_PureRat_AG_2147965241_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/PureRat.AG!MTB"
        threat_id = "2147965241"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "PureRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "18"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "System.Collections.Generic.IEnumerator<PureHVNC_Lib.Packets.FileManager.TransferPack>.get_Current" ascii //weight: 2
        $x_2_2 = "CreateDecryptor" ascii //weight: 2
        $x_2_3 = "GZipStream" ascii //weight: 2
        $x_2_4 = "System.Net.Sockets" ascii //weight: 2
        $x_2_5 = "ProtoBuf.Serializers.IProtoSerializer.Write" ascii //weight: 2
        $x_2_6 = "ProtoBuf.Serializers.IProtoTypeSerializer.HasCallbacks" ascii //weight: 2
        $x_2_7 = "FromBase64String" ascii //weight: 2
        $x_2_8 = "Microsoft.CodeAnalysis" ascii //weight: 2
        $x_2_9 = "WritePacked" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_PureRat_AH_2147965370_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/PureRat.AH!MTB"
        threat_id = "2147965370"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "PureRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "22"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {05 00 04 7b ?? 05 00 04 61 28 b1 0a 00 06 28}  //weight: 6, accuracy: Low
        $x_6_2 = {05 00 04 7b ?? 05 00 04 61 28 ab 0a 00 06 20}  //weight: 6, accuracy: Low
        $x_2_3 = "CreateDecryptor" ascii //weight: 2
        $x_2_4 = "GZipStream" ascii //weight: 2
        $x_2_5 = "System.Net.Sockets" ascii //weight: 2
        $x_2_6 = "ProtoBuf.Serializers.IProtoSerializer.Write" ascii //weight: 2
        $x_2_7 = "ProtoBuf.Serializers.IProtoTypeSerializer.HasCallbacks" ascii //weight: 2
        $x_2_8 = "FromBase64String" ascii //weight: 2
        $x_2_9 = "Microsoft.CodeAnalysis" ascii //weight: 2
        $x_2_10 = "WritePacked" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_6_*) and 8 of ($x_2_*))) or
            ((2 of ($x_6_*) and 5 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_PureRat_AI_2147965657_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/PureRat.AI!MTB"
        threat_id = "2147965657"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "PureRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "22"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {73 20 00 00 06 73 d0 00 00 06 25 7e 41 06 00 04 28 ?? 0f 00 06 7e 42 06 00 04 28 ?? 0f 00 06 25 11 01 7e 43 06 00 04 28 ?? 0f 00 06 7e 44 06 00 04 28 ?? 0f 00 06 7e 3e 06 00 04 28 ?? 0f 00 06 11 05 28 ?? 00 00 2b 28 ?? 00 00 2b 7e 2e 06 00 04}  //weight: 6, accuracy: Low
        $x_2_2 = "CreateDecryptor" ascii //weight: 2
        $x_2_3 = "GZipStream" ascii //weight: 2
        $x_2_4 = "System.Net.Sockets" ascii //weight: 2
        $x_2_5 = "ProtoBuf.Serializers.IProtoSerializer.Write" ascii //weight: 2
        $x_2_6 = "ProtoBuf.Serializers.IProtoTypeSerializer.HasCallbacks" ascii //weight: 2
        $x_2_7 = "FromBase64String" ascii //weight: 2
        $x_2_8 = "Microsoft.CodeAnalysis" ascii //weight: 2
        $x_2_9 = "WritePacked" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_PureRat_AJ_2147966092_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/PureRat.AJ!MTB"
        threat_id = "2147966092"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "PureRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "27"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {06 2a 00 00 2e 28 23 0b 00 06 28 01 00 00 06 2a 13 30 04 00 9a 00 00 00 01 00 00 11 20}  //weight: 6, accuracy: High
        $x_6_2 = {28 25 0a 00 06 28 01 00 00 06 2a ae 7e}  //weight: 6, accuracy: High
        $x_5_3 = "m8DE" ascii //weight: 5
        $x_5_4 = "PureHVNC_Lib." ascii //weight: 5
        $x_2_5 = "CreateDecryptor" ascii //weight: 2
        $x_2_6 = "GZipStream" ascii //weight: 2
        $x_2_7 = "System.Net.Sockets" ascii //weight: 2
        $x_2_8 = "ProtoBuf.Serializers.IProtoSerializer.Write" ascii //weight: 2
        $x_2_9 = "ProtoBuf.Serializers.IProtoTypeSerializer.HasCallbacks" ascii //weight: 2
        $x_2_10 = "FromBase64String" ascii //weight: 2
        $x_2_11 = "Microsoft.CodeAnalysis" ascii //weight: 2
        $x_2_12 = "WritePacked" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_6_*) and 1 of ($x_5_*) and 8 of ($x_2_*))) or
            ((1 of ($x_6_*) and 2 of ($x_5_*) and 6 of ($x_2_*))) or
            ((2 of ($x_6_*) and 8 of ($x_2_*))) or
            ((2 of ($x_6_*) and 1 of ($x_5_*) and 5 of ($x_2_*))) or
            ((2 of ($x_6_*) and 2 of ($x_5_*) and 3 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_PureRat_AK_2147966607_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/PureRat.AK!MTB"
        threat_id = "2147966607"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "PureRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "27"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {28 01 00 00 06 2a 00 ae 7e}  //weight: 6, accuracy: High
        $x_6_2 = {28 24 0b 00 06 28 01 00 00 06 2a}  //weight: 6, accuracy: High
        $x_5_3 = "m8DD" ascii //weight: 5
        $x_5_4 = "m8DE" ascii //weight: 5
        $x_5_5 = "PureHVNC_Lib." ascii //weight: 5
        $x_2_6 = "CreateDecryptor" ascii //weight: 2
        $x_2_7 = "GZipStream" ascii //weight: 2
        $x_2_8 = "System.Net.Sockets" ascii //weight: 2
        $x_2_9 = "ProtoBuf.Serializers.IProtoSerializer.Write" ascii //weight: 2
        $x_2_10 = "ProtoBuf.Serializers.IProtoTypeSerializer.HasCallbacks" ascii //weight: 2
        $x_2_11 = "FromBase64String" ascii //weight: 2
        $x_2_12 = "Microsoft.CodeAnalysis" ascii //weight: 2
        $x_2_13 = "WritePacked" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_5_*) and 6 of ($x_2_*))) or
            ((1 of ($x_6_*) and 1 of ($x_5_*) and 8 of ($x_2_*))) or
            ((1 of ($x_6_*) and 2 of ($x_5_*) and 6 of ($x_2_*))) or
            ((1 of ($x_6_*) and 3 of ($x_5_*) and 3 of ($x_2_*))) or
            ((2 of ($x_6_*) and 8 of ($x_2_*))) or
            ((2 of ($x_6_*) and 1 of ($x_5_*) and 5 of ($x_2_*))) or
            ((2 of ($x_6_*) and 2 of ($x_5_*) and 3 of ($x_2_*))) or
            ((2 of ($x_6_*) and 3 of ($x_5_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_PureRat_AL_2147966990_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/PureRat.AL!MTB"
        threat_id = "2147966990"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "PureRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "27"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {04 00 04 28 ?? 0a 00 06 7e ?? 04 00 04 28 ?? 0a 00 06 7e ?? 04 00 04 28 ?? 0a 00 06 0a 06 7e ?? 04 00 04 28 ?? 0a 00 06 1f 24 28 ?? 00 00 0a 7e ?? 04 00 04 28 ?? 0a 00 06 7e ?? 04 00 04 28 ?? 0a 00 06 39 05 00 00 00 dd 4b 00 00 00 73 10 00 00 0a 25 17 7e}  //weight: 6, accuracy: Low
        $x_5_2 = "m8DD" ascii //weight: 5
        $x_5_3 = "m8DE" ascii //weight: 5
        $x_5_4 = "PureHVNC_Lib." ascii //weight: 5
        $x_2_5 = "CreateDecryptor" ascii //weight: 2
        $x_2_6 = "GZipStream" ascii //weight: 2
        $x_2_7 = "System.Net.Sockets" ascii //weight: 2
        $x_2_8 = "ProtoBuf.Serializers.IProtoSerializer.Write" ascii //weight: 2
        $x_2_9 = "ProtoBuf.Serializers.IProtoTypeSerializer.HasCallbacks" ascii //weight: 2
        $x_2_10 = "FromBase64String" ascii //weight: 2
        $x_2_11 = "Microsoft.CodeAnalysis" ascii //weight: 2
        $x_2_12 = "WritePacked" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_5_*) and 6 of ($x_2_*))) or
            ((1 of ($x_6_*) and 1 of ($x_5_*) and 8 of ($x_2_*))) or
            ((1 of ($x_6_*) and 2 of ($x_5_*) and 6 of ($x_2_*))) or
            ((1 of ($x_6_*) and 3 of ($x_5_*) and 3 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_PureRat_AM_2147967202_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/PureRat.AM!MTB"
        threat_id = "2147967202"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "PureRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {02 75 0c 00 00 02 0a 06 3a 05 00 00 00 dd 9e 00 00 00 06 6f ?? 00 00 06 28 ?? 00 00 06 0b 07 75 08 00 00 02 39 0b 00 00 00 03 28 ?? 00 00 06 38 49 00 00 00 07 75 06 00 00 02 39 1b 00 00 00 17 80 04 00 00 04 28 ?? 00 00 06 28 ?? 00 00 06 03 28 ?? 00 00 06 38 23 00 00 00 07 75 07 00 00 02 39 18}  //weight: 6, accuracy: Low
        $x_2_2 = "Steam Blocker Client for PureRAT" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_PureRat_AN_2147967269_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/PureRat.AN!MTB"
        threat_id = "2147967269"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "PureRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {0b 38 37 00 00 00 06 07 a3 11 00 00 01 0c 08 6f ?? 00 00 0a 6f ?? 00 00 0a 28 ?? 00 00 06 6f ?? 00 00 0a 39 06 00 00 00 08 6f ?? 00 00 0a dd 06 00 00 00 26 dd 00 00 00 00 07 17 58 0b 07 06 8e 69 32 c3 dd 06 00 00 00 26 dd 00 00 00 00 20 88 13 00 00 28}  //weight: 6, accuracy: Low
        $x_2_2 = "Steam Blocker Client for PureRAT" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_PureRat_AO_2147967447_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/PureRat.AO!MTB"
        threat_id = "2147967447"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "PureRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {7e 06 00 00 04 39 10 00 00 00 7e 06 00 00 04 6f ?? 00 00 0a 39 01 00 00 00 2a 7e f1 02 00 04 25 3a 17 00 00 00 26 7e ef 02 00 04 fe 06 8e 06 00 06 73 11 00 00 0a 25 80 f1 02 00 04 73 12 00 00 0a 80 06 00 00 04 7e 06 00 00 04 17 6f ?? 00 00 0a 7e 06 00 00 04 6f ?? 00 00 0a 2a}  //weight: 6, accuracy: Low
        $x_2_2 = "Steam Blocker Client for PureRAT" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_PureRat_AP_2147967737_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/PureRat.AP!MTB"
        threat_id = "2147967737"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "PureRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "27"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {11 02 7e 21 06 00 04 28 ?? 0e 00 06 1f 24 28 ?? 00 00 0a 7e 21 06 00 04 28 ?? 0e 00 06 7e 22 06 00 04 28 ?? 0e 00 06 39 1f 00 00 00 20 00 00 00 00 7e 07 06 00 04 7b ef 05 00 04 3a 89 ff ff ff 26 20 06 00 00 00 38 7e ff ff ff 73 11 00 00 0a 25 17 7e 23 06 00 04}  //weight: 6, accuracy: Low
        $x_5_2 = "m8DD" ascii //weight: 5
        $x_5_3 = "m8DE" ascii //weight: 5
        $x_5_4 = "m8DC" ascii //weight: 5
        $x_5_5 = "PureHVNC_Lib." ascii //weight: 5
        $x_2_6 = "CreateDecryptor" ascii //weight: 2
        $x_2_7 = "GZipStream" ascii //weight: 2
        $x_2_8 = "System.Net.Sockets" ascii //weight: 2
        $x_2_9 = "ProtoBuf.Serializers.IProtoSerializer.Write" ascii //weight: 2
        $x_2_10 = "ProtoBuf.Serializers.IProtoTypeSerializer.HasCallbacks" ascii //weight: 2
        $x_2_11 = "FromBase64String" ascii //weight: 2
        $x_2_12 = "Microsoft.CodeAnalysis" ascii //weight: 2
        $x_2_13 = "WritePacked" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_5_*) and 6 of ($x_2_*))) or
            ((4 of ($x_5_*) and 4 of ($x_2_*))) or
            ((1 of ($x_6_*) and 1 of ($x_5_*) and 8 of ($x_2_*))) or
            ((1 of ($x_6_*) and 2 of ($x_5_*) and 6 of ($x_2_*))) or
            ((1 of ($x_6_*) and 3 of ($x_5_*) and 3 of ($x_2_*))) or
            ((1 of ($x_6_*) and 4 of ($x_5_*) and 1 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_PureRat_AQ_2147967858_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/PureRat.AQ!MTB"
        threat_id = "2147967858"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "PureRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "27"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {73 10 00 00 0a 25 17 7e 1f 06 00 04 28 ?? 0e 00 06 25 17 7e 20 06 00 04 28 ?? 0e 00 06 25 11 03 7e 21 06 00 04 28 ?? 0e 00 06 7e 22 06 00 04 28 ?? 0e 00 06 26 20 09 00 00 00 7e 10 06 00 04 7b c6 05 00 04 39 8f ff ff ff 26 20 00 00 00 00 38 84 ff ff ff dd 12 ff ff ff 20 09}  //weight: 6, accuracy: Low
        $x_5_2 = "m8DD" ascii //weight: 5
        $x_5_3 = "m8DE" ascii //weight: 5
        $x_5_4 = "m8DC" ascii //weight: 5
        $x_5_5 = "PureHVNC_Lib." ascii //weight: 5
        $x_2_6 = "CreateDecryptor" ascii //weight: 2
        $x_2_7 = "GZipStream" ascii //weight: 2
        $x_2_8 = "System.Net.Sockets" ascii //weight: 2
        $x_2_9 = "ProtoBuf.Serializers.IProtoSerializer.Write" ascii //weight: 2
        $x_2_10 = "ProtoBuf.Serializers.IProtoTypeSerializer.HasCallbacks" ascii //weight: 2
        $x_2_11 = "FromBase64String" ascii //weight: 2
        $x_2_12 = "Microsoft.CodeAnalysis" ascii //weight: 2
        $x_2_13 = "WritePacked" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_5_*) and 6 of ($x_2_*))) or
            ((4 of ($x_5_*) and 4 of ($x_2_*))) or
            ((1 of ($x_6_*) and 1 of ($x_5_*) and 8 of ($x_2_*))) or
            ((1 of ($x_6_*) and 2 of ($x_5_*) and 6 of ($x_2_*))) or
            ((1 of ($x_6_*) and 3 of ($x_5_*) and 3 of ($x_2_*))) or
            ((1 of ($x_6_*) and 4 of ($x_5_*) and 1 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_PureRat_AR_2147968184_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/PureRat.AR!MTB"
        threat_id = "2147968184"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "PureRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {72 59 00 00 70 28 14 00 00 0a 0b 72 9b 00 00 70 28 14 00 00 0a 0c 28 15 00 00 0a 13 06 11 06 07 6f 16 00 00 0a 11 06 08 6f 17 00 00 0a 11 06 17 6f 18 00 00 0a 11 06 18 6f 19 00 00 0a 11 06 6f 1a 00 00 0a 13 07 11 07 06 16 06 8e 69 6f 1b 00 00 0a 0d de 18}  //weight: 6, accuracy: High
        $x_5_2 = "PayloadSource.zip" ascii //weight: 5
        $x_1_3 = "GZipStream" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_PureRat_AS_2147968751_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/PureRat.AS!MTB"
        threat_id = "2147968751"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "PureRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "27"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {04 00 04 28 ?? 0e 00 06 7e ?? 04 00 04 28 ?? 0e 00 06 7e ?? 00 00 04 7e}  //weight: 6, accuracy: Low
        $x_5_2 = "m8DD" ascii //weight: 5
        $x_5_3 = "m8DE" ascii //weight: 5
        $x_5_4 = "m8DC" ascii //weight: 5
        $x_5_5 = "PureHVNC_Lib." ascii //weight: 5
        $x_2_6 = "CreateDecryptor" ascii //weight: 2
        $x_2_7 = "GZipStream" ascii //weight: 2
        $x_2_8 = "System.Net.Sockets" ascii //weight: 2
        $x_2_9 = "ProtoBuf.Serializers.IProtoSerializer.Write" ascii //weight: 2
        $x_2_10 = "ProtoBuf.Serializers.IProtoTypeSerializer.HasCallbacks" ascii //weight: 2
        $x_2_11 = "FromBase64String" ascii //weight: 2
        $x_2_12 = "Microsoft.CodeAnalysis" ascii //weight: 2
        $x_2_13 = "WritePacked" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_5_*) and 6 of ($x_2_*))) or
            ((4 of ($x_5_*) and 4 of ($x_2_*))) or
            ((1 of ($x_6_*) and 1 of ($x_5_*) and 8 of ($x_2_*))) or
            ((1 of ($x_6_*) and 2 of ($x_5_*) and 6 of ($x_2_*))) or
            ((1 of ($x_6_*) and 3 of ($x_5_*) and 3 of ($x_2_*))) or
            ((1 of ($x_6_*) and 4 of ($x_5_*) and 1 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_PureRat_AT_2147968977_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/PureRat.AT!MTB"
        threat_id = "2147968977"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "PureRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "21"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {00 06 75 09 00 00 01 25 13 0b 72 01 00 00 70 7e}  //weight: 6, accuracy: High
        $x_5_2 = "m8DD" ascii //weight: 5
        $x_5_3 = "m8DE" ascii //weight: 5
        $x_5_4 = "m8DC" ascii //weight: 5
        $x_2_5 = "protobuf-net" ascii //weight: 2
        $x_2_6 = "CreateDecryptor" ascii //weight: 2
        $x_2_7 = "GZipStream" ascii //weight: 2
        $x_2_8 = "System.Net.Sockets" ascii //weight: 2
        $x_2_9 = "FromBase64String" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_5_*) and 3 of ($x_2_*))) or
            ((1 of ($x_6_*) and 1 of ($x_5_*) and 5 of ($x_2_*))) or
            ((1 of ($x_6_*) and 2 of ($x_5_*) and 3 of ($x_2_*))) or
            ((1 of ($x_6_*) and 3 of ($x_5_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_PureRat_AU_2147969079_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/PureRat.AU!MTB"
        threat_id = "2147969079"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "PureRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "21"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {20 27 02 00 00 7e ?? 02 00 04 28 ?? 07 00 06}  //weight: 6, accuracy: Low
        $x_5_2 = "m8DD" ascii //weight: 5
        $x_5_3 = "m8DE" ascii //weight: 5
        $x_5_4 = "m8DC" ascii //weight: 5
        $x_2_5 = "protobuf-net" ascii //weight: 2
        $x_2_6 = "CreateDecryptor" ascii //weight: 2
        $x_2_7 = "GZipStream" ascii //weight: 2
        $x_2_8 = "System.Net.Sockets" ascii //weight: 2
        $x_2_9 = "FromBase64String" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_5_*) and 3 of ($x_2_*))) or
            ((1 of ($x_6_*) and 1 of ($x_5_*) and 5 of ($x_2_*))) or
            ((1 of ($x_6_*) and 2 of ($x_5_*) and 3 of ($x_2_*))) or
            ((1 of ($x_6_*) and 3 of ($x_5_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_PureRat_AV_2147969171_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/PureRat.AV!MTB"
        threat_id = "2147969171"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "PureRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "27"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {61 7e 51 04 00 04 28 ?? 0b 00 06 6f ?? 00 00 0a 25}  //weight: 6, accuracy: Low
        $x_5_2 = "m8DD" ascii //weight: 5
        $x_5_3 = "m8DE" ascii //weight: 5
        $x_5_4 = "m8DC" ascii //weight: 5
        $x_5_5 = "PureHVNC_Lib." ascii //weight: 5
        $x_2_6 = "CreateDecryptor" ascii //weight: 2
        $x_2_7 = "GZipStream" ascii //weight: 2
        $x_2_8 = "System.Net.Sockets" ascii //weight: 2
        $x_2_9 = "ProtoBuf.Serializers.IProtoSerializer.Write" ascii //weight: 2
        $x_2_10 = "ProtoBuf.Serializers.IProtoTypeSerializer.HasCallbacks" ascii //weight: 2
        $x_2_11 = "FromBase64String" ascii //weight: 2
        $x_2_12 = "Microsoft.CodeAnalysis" ascii //weight: 2
        $x_2_13 = "WritePacked" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_5_*) and 6 of ($x_2_*))) or
            ((4 of ($x_5_*) and 4 of ($x_2_*))) or
            ((1 of ($x_6_*) and 1 of ($x_5_*) and 8 of ($x_2_*))) or
            ((1 of ($x_6_*) and 2 of ($x_5_*) and 6 of ($x_2_*))) or
            ((1 of ($x_6_*) and 3 of ($x_5_*) and 3 of ($x_2_*))) or
            ((1 of ($x_6_*) and 4 of ($x_5_*) and 1 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_PureRat_AW_2147969688_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/PureRat.AW!MTB"
        threat_id = "2147969688"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "PureRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "23"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {02 00 04 28 ?? 06 00 06 6f ?? 00 00 0a 20}  //weight: 6, accuracy: Low
        $x_5_2 = "m8DD" ascii //weight: 5
        $x_5_3 = "m8DE" ascii //weight: 5
        $x_5_4 = "m8DC" ascii //weight: 5
        $x_2_5 = "protobuf-net" ascii //weight: 2
        $x_2_6 = "CreateDecryptor" ascii //weight: 2
        $x_2_7 = "GZipStream" ascii //weight: 2
        $x_2_8 = "System.Net.Sockets" ascii //weight: 2
        $x_2_9 = "FromBase64String" ascii //weight: 2
        $x_2_10 = "set_UseShellExecute" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_5_*) and 4 of ($x_2_*))) or
            ((1 of ($x_6_*) and 1 of ($x_5_*) and 6 of ($x_2_*))) or
            ((1 of ($x_6_*) and 2 of ($x_5_*) and 4 of ($x_2_*))) or
            ((1 of ($x_6_*) and 3 of ($x_5_*) and 1 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_PureRat_AX_2147969973_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/PureRat.AX!MTB"
        threat_id = "2147969973"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "PureRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "27"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {04 00 04 61 7e ?? 04 00 04 28 ?? 0d 00 06 20}  //weight: 6, accuracy: Low
        $x_5_2 = "m8DD" ascii //weight: 5
        $x_5_3 = "m8DE" ascii //weight: 5
        $x_5_4 = "m8DC" ascii //weight: 5
        $x_5_5 = "PureHVNC_Lib." ascii //weight: 5
        $x_2_6 = "CreateDecryptor" ascii //weight: 2
        $x_2_7 = "GZipStream" ascii //weight: 2
        $x_2_8 = "System.Net.Sockets" ascii //weight: 2
        $x_2_9 = "ProtoBuf.Serializers.IProtoSerializer.Write" ascii //weight: 2
        $x_2_10 = "ProtoBuf.Serializers.IProtoTypeSerializer.HasCallbacks" ascii //weight: 2
        $x_2_11 = "FromBase64String" ascii //weight: 2
        $x_2_12 = "Microsoft.CodeAnalysis" ascii //weight: 2
        $x_2_13 = "WritePacked" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_5_*) and 6 of ($x_2_*))) or
            ((4 of ($x_5_*) and 4 of ($x_2_*))) or
            ((1 of ($x_6_*) and 1 of ($x_5_*) and 8 of ($x_2_*))) or
            ((1 of ($x_6_*) and 2 of ($x_5_*) and 6 of ($x_2_*))) or
            ((1 of ($x_6_*) and 3 of ($x_5_*) and 3 of ($x_2_*))) or
            ((1 of ($x_6_*) and 4 of ($x_5_*) and 1 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_PureRat_AY_2147970158_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/PureRat.AY!MTB"
        threat_id = "2147970158"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "PureRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "27"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {05 00 04 20 38 00 00 00 28 ?? 0b 00 06}  //weight: 6, accuracy: Low
        $x_5_2 = "m8DD" ascii //weight: 5
        $x_5_3 = "m8DE" ascii //weight: 5
        $x_5_4 = "m8DC" ascii //weight: 5
        $x_5_5 = "PureHVNC_Lib." ascii //weight: 5
        $x_2_6 = "CreateDecryptor" ascii //weight: 2
        $x_2_7 = "GZipStream" ascii //weight: 2
        $x_2_8 = "System.Net.Sockets" ascii //weight: 2
        $x_2_9 = "ProtoBuf.Serializers.IProtoSerializer.Write" ascii //weight: 2
        $x_2_10 = "ProtoBuf.Serializers.IProtoTypeSerializer.HasCallbacks" ascii //weight: 2
        $x_2_11 = "FromBase64String" ascii //weight: 2
        $x_2_12 = "Microsoft.CodeAnalysis" ascii //weight: 2
        $x_2_13 = "WritePacked" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_5_*) and 6 of ($x_2_*))) or
            ((4 of ($x_5_*) and 4 of ($x_2_*))) or
            ((1 of ($x_6_*) and 1 of ($x_5_*) and 8 of ($x_2_*))) or
            ((1 of ($x_6_*) and 2 of ($x_5_*) and 6 of ($x_2_*))) or
            ((1 of ($x_6_*) and 3 of ($x_5_*) and 3 of ($x_2_*))) or
            ((1 of ($x_6_*) and 4 of ($x_5_*) and 1 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_PureRat_AZ_2147970326_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/PureRat.AZ!MTB"
        threat_id = "2147970326"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "PureRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "27"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {0c 00 06 17 28 ?? 07 00 06 28 ?? 00 00 0a 7e}  //weight: 6, accuracy: Low
        $x_5_2 = "m8DD" ascii //weight: 5
        $x_5_3 = "m8DE" ascii //weight: 5
        $x_5_4 = "m8DC" ascii //weight: 5
        $x_5_5 = "PureHVNC_Lib." ascii //weight: 5
        $x_2_6 = "CreateDecryptor" ascii //weight: 2
        $x_2_7 = "GZipStream" ascii //weight: 2
        $x_2_8 = "System.Net.Sockets" ascii //weight: 2
        $x_2_9 = "ProtoBuf.Serializers.IProtoSerializer.Write" ascii //weight: 2
        $x_2_10 = "ProtoBuf.Serializers.IProtoTypeSerializer.HasCallbacks" ascii //weight: 2
        $x_2_11 = "FromBase64String" ascii //weight: 2
        $x_2_12 = "Microsoft.CodeAnalysis" ascii //weight: 2
        $x_2_13 = "WritePacked" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_5_*) and 6 of ($x_2_*))) or
            ((4 of ($x_5_*) and 4 of ($x_2_*))) or
            ((1 of ($x_6_*) and 1 of ($x_5_*) and 8 of ($x_2_*))) or
            ((1 of ($x_6_*) and 2 of ($x_5_*) and 6 of ($x_2_*))) or
            ((1 of ($x_6_*) and 3 of ($x_5_*) and 3 of ($x_2_*))) or
            ((1 of ($x_6_*) and 4 of ($x_5_*) and 1 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_PureRat_ABA_2147970778_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/PureRat.ABA!MTB"
        threat_id = "2147970778"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "PureRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "29"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {01 00 06 6f ?? 00 00 06 7e ?? 04 00 04 28}  //weight: 6, accuracy: Low
        $x_6_2 = {01 00 06 6f ?? 00 00 06 7e ?? 03 00 04 28}  //weight: 6, accuracy: Low
        $x_5_3 = "m8DD" ascii //weight: 5
        $x_5_4 = "m8DE" ascii //weight: 5
        $x_5_5 = "m8DC" ascii //weight: 5
        $x_5_6 = "PureHVNC_Lib." ascii //weight: 5
        $x_2_7 = "CreateDecryptor" ascii //weight: 2
        $x_2_8 = "GZipStream" ascii //weight: 2
        $x_2_9 = "System.Net.Sockets" ascii //weight: 2
        $x_2_10 = "ProtoBuf.Serializers.IProtoSerializer.Write" ascii //weight: 2
        $x_2_11 = "ProtoBuf.Serializers.IProtoTypeSerializer.HasCallbacks" ascii //weight: 2
        $x_2_12 = "FromBase64String" ascii //weight: 2
        $x_2_13 = "Microsoft.CodeAnalysis" ascii //weight: 2
        $x_2_14 = "WritePacked" ascii //weight: 2
        $x_2_15 = "set_UseShellExecute" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_5_*) and 7 of ($x_2_*))) or
            ((4 of ($x_5_*) and 5 of ($x_2_*))) or
            ((1 of ($x_6_*) and 1 of ($x_5_*) and 9 of ($x_2_*))) or
            ((1 of ($x_6_*) and 2 of ($x_5_*) and 7 of ($x_2_*))) or
            ((1 of ($x_6_*) and 3 of ($x_5_*) and 4 of ($x_2_*))) or
            ((1 of ($x_6_*) and 4 of ($x_5_*) and 2 of ($x_2_*))) or
            ((2 of ($x_6_*) and 9 of ($x_2_*))) or
            ((2 of ($x_6_*) and 1 of ($x_5_*) and 6 of ($x_2_*))) or
            ((2 of ($x_6_*) and 2 of ($x_5_*) and 4 of ($x_2_*))) or
            ((2 of ($x_6_*) and 3 of ($x_5_*) and 1 of ($x_2_*))) or
            ((2 of ($x_6_*) and 4 of ($x_5_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_PureRat_ABB_2147970974_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/PureRat.ABB!MTB"
        threat_id = "2147970974"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "PureRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "29"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {03 00 04 61 7e ?? 04 00 04 28 ?? 0c 00 06 20}  //weight: 6, accuracy: Low
        $x_5_2 = "m8DD" ascii //weight: 5
        $x_5_3 = "m8DE" ascii //weight: 5
        $x_5_4 = "m8DC" ascii //weight: 5
        $x_5_5 = "PureHVNC_Lib." ascii //weight: 5
        $x_2_6 = "CreateDecryptor" ascii //weight: 2
        $x_2_7 = "GZipStream" ascii //weight: 2
        $x_2_8 = "System.Net.Sockets" ascii //weight: 2
        $x_2_9 = "ProtoBuf.Serializers.IProtoSerializer.Write" ascii //weight: 2
        $x_2_10 = "ProtoBuf.Serializers.IProtoTypeSerializer.HasCallbacks" ascii //weight: 2
        $x_2_11 = "FromBase64String" ascii //weight: 2
        $x_2_12 = "Microsoft.CodeAnalysis" ascii //weight: 2
        $x_2_13 = "WritePacked" ascii //weight: 2
        $x_2_14 = "set_UseShellExecute" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_5_*) and 7 of ($x_2_*))) or
            ((4 of ($x_5_*) and 5 of ($x_2_*))) or
            ((1 of ($x_6_*) and 1 of ($x_5_*) and 9 of ($x_2_*))) or
            ((1 of ($x_6_*) and 2 of ($x_5_*) and 7 of ($x_2_*))) or
            ((1 of ($x_6_*) and 3 of ($x_5_*) and 4 of ($x_2_*))) or
            ((1 of ($x_6_*) and 4 of ($x_5_*) and 2 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_PureRat_ABC_2147971237_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/PureRat.ABC!MTB"
        threat_id = "2147971237"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "PureRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "29"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {03 00 04 61 7e ?? 03 00 04 28 ?? 0c 00 06 20}  //weight: 6, accuracy: Low
        $x_5_2 = "m8DD" ascii //weight: 5
        $x_5_3 = "m8DE" ascii //weight: 5
        $x_5_4 = "m8DC" ascii //weight: 5
        $x_5_5 = "PureHVNC_Lib." ascii //weight: 5
        $x_2_6 = "CreateDecryptor" ascii //weight: 2
        $x_2_7 = "GZipStream" ascii //weight: 2
        $x_2_8 = "System.Net.Sockets" ascii //weight: 2
        $x_2_9 = "ProtoBuf.Serializers.IProtoSerializer.Write" ascii //weight: 2
        $x_2_10 = "ProtoBuf.Serializers.IProtoTypeSerializer.HasCallbacks" ascii //weight: 2
        $x_2_11 = "FromBase64String" ascii //weight: 2
        $x_2_12 = "Microsoft.CodeAnalysis" ascii //weight: 2
        $x_2_13 = "WritePacked" ascii //weight: 2
        $x_2_14 = "set_UseShellExecute" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_5_*) and 7 of ($x_2_*))) or
            ((4 of ($x_5_*) and 5 of ($x_2_*))) or
            ((1 of ($x_6_*) and 1 of ($x_5_*) and 9 of ($x_2_*))) or
            ((1 of ($x_6_*) and 2 of ($x_5_*) and 7 of ($x_2_*))) or
            ((1 of ($x_6_*) and 3 of ($x_5_*) and 4 of ($x_2_*))) or
            ((1 of ($x_6_*) and 4 of ($x_5_*) and 2 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_PureRat_ABD_2147971487_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/PureRat.ABD!MTB"
        threat_id = "2147971487"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "PureRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "29"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {05 00 06 1f 24 28 ?? 00 00 0a 7e ?? 01 00 04 28}  //weight: 6, accuracy: Low
        $x_5_2 = "m8DD" ascii //weight: 5
        $x_5_3 = "m8DE" ascii //weight: 5
        $x_5_4 = "m8DC" ascii //weight: 5
        $x_5_5 = "PureHVNC_Lib." ascii //weight: 5
        $x_2_6 = "CreateDecryptor" ascii //weight: 2
        $x_2_7 = "GZipStream" ascii //weight: 2
        $x_2_8 = "System.Net.Sockets" ascii //weight: 2
        $x_2_9 = "Debugger Detected" ascii //weight: 2
        $x_2_10 = "FromBase64String" ascii //weight: 2
        $x_2_11 = "set_UseShellExecute" ascii //weight: 2
        $x_2_12 = "GetFolderPath" ascii //weight: 2
        $x_2_13 = "WriteByte" ascii //weight: 2
        $x_2_14 = "set_IV" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_5_*) and 7 of ($x_2_*))) or
            ((4 of ($x_5_*) and 5 of ($x_2_*))) or
            ((1 of ($x_6_*) and 1 of ($x_5_*) and 9 of ($x_2_*))) or
            ((1 of ($x_6_*) and 2 of ($x_5_*) and 7 of ($x_2_*))) or
            ((1 of ($x_6_*) and 3 of ($x_5_*) and 4 of ($x_2_*))) or
            ((1 of ($x_6_*) and 4 of ($x_5_*) and 2 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_PureRat_ABE_2147971909_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/PureRat.ABE!MTB"
        threat_id = "2147971909"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "PureRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "29"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {28 06 00 00 0a 6f ?? 00 00 0a 6f ?? 00 00 0a 17 28 ?? 00 00 06 28 0a}  //weight: 6, accuracy: Low
        $x_5_2 = "m8DD" ascii //weight: 5
        $x_5_3 = "m8DE" ascii //weight: 5
        $x_5_4 = "m8DC" ascii //weight: 5
        $x_5_5 = "PureHVNC_Lib." ascii //weight: 5
        $x_2_6 = "CreateDecryptor" ascii //weight: 2
        $x_2_7 = "GZipStream" ascii //weight: 2
        $x_2_8 = "System.Net.Sockets" ascii //weight: 2
        $x_2_9 = "ReadAllBytes" ascii //weight: 2
        $x_2_10 = "FromBase64String" ascii //weight: 2
        $x_2_11 = "set_UseShellExecute" ascii //weight: 2
        $x_2_12 = "GetFolderPath" ascii //weight: 2
        $x_2_13 = "WriteByte" ascii //weight: 2
        $x_2_14 = "set_IV" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_5_*) and 7 of ($x_2_*))) or
            ((4 of ($x_5_*) and 5 of ($x_2_*))) or
            ((1 of ($x_6_*) and 1 of ($x_5_*) and 9 of ($x_2_*))) or
            ((1 of ($x_6_*) and 2 of ($x_5_*) and 7 of ($x_2_*))) or
            ((1 of ($x_6_*) and 3 of ($x_5_*) and 4 of ($x_2_*))) or
            ((1 of ($x_6_*) and 4 of ($x_5_*) and 2 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_PureRat_ABF_2147972383_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/PureRat.ABF!MTB"
        threat_id = "2147972383"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "PureRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "29"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {05 00 04 7b ?? 05 00 04 61 7e ?? 06 00 04 28 a5 0f 00 06}  //weight: 6, accuracy: Low
        $x_5_2 = "m8DD" ascii //weight: 5
        $x_5_3 = "m8DE" ascii //weight: 5
        $x_5_4 = "m8DC" ascii //weight: 5
        $x_5_5 = "PureHVNC_Lib." ascii //weight: 5
        $x_2_6 = "CreateDecryptor" ascii //weight: 2
        $x_2_7 = "GZipStream" ascii //weight: 2
        $x_2_8 = "System.Net.Sockets" ascii //weight: 2
        $x_2_9 = "ProtoBuf.Serializers.IProtoSerializer.Write" ascii //weight: 2
        $x_2_10 = "ProtoBuf.Serializers.IProtoTypeSerializer.HasCallbacks" ascii //weight: 2
        $x_2_11 = "FromBase64String" ascii //weight: 2
        $x_2_12 = "Microsoft.CodeAnalysis" ascii //weight: 2
        $x_2_13 = "WritePacked" ascii //weight: 2
        $x_2_14 = "set_UseShellExecute" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_5_*) and 7 of ($x_2_*))) or
            ((4 of ($x_5_*) and 5 of ($x_2_*))) or
            ((1 of ($x_6_*) and 1 of ($x_5_*) and 9 of ($x_2_*))) or
            ((1 of ($x_6_*) and 2 of ($x_5_*) and 7 of ($x_2_*))) or
            ((1 of ($x_6_*) and 3 of ($x_5_*) and 4 of ($x_2_*))) or
            ((1 of ($x_6_*) and 4 of ($x_5_*) and 2 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_PureRat_ABH_2147973023_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/PureRat.ABH!MTB"
        threat_id = "2147973023"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "PureRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "27"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {03 00 04 7b ?? 03 00 04 61 7e ?? 04 00 04 28 ?? 08 00 06 20}  //weight: 6, accuracy: Low
        $x_5_2 = "m8DD" ascii //weight: 5
        $x_5_3 = "m8DE" ascii //weight: 5
        $x_5_4 = "m8DC" ascii //weight: 5
        $x_2_5 = "protobuf-net" ascii //weight: 2
        $x_2_6 = "CreateDecryptor" ascii //weight: 2
        $x_2_7 = "ReadAllBytes" ascii //weight: 2
        $x_2_8 = "GZipStream" ascii //weight: 2
        $x_2_9 = "GetFolderPath" ascii //weight: 2
        $x_2_10 = "FromBase64String" ascii //weight: 2
        $x_2_11 = "set_UseShellExecute" ascii //weight: 2
        $x_2_12 = "set_IV" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_5_*) and 6 of ($x_2_*))) or
            ((1 of ($x_6_*) and 1 of ($x_5_*) and 8 of ($x_2_*))) or
            ((1 of ($x_6_*) and 2 of ($x_5_*) and 6 of ($x_2_*))) or
            ((1 of ($x_6_*) and 3 of ($x_5_*) and 3 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_PureRat_ABI_2147973711_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/PureRat.ABI!MTB"
        threat_id = "2147973711"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "PureRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "27"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {03 00 06 7e ?? 02 00 04 28 ?? 07 00 06 7e cb 02 00 04 28 ?? 07 00 06 2a}  //weight: 6, accuracy: Low
        $x_5_2 = "m8DD" ascii //weight: 5
        $x_5_3 = "m8DE" ascii //weight: 5
        $x_5_4 = "m8DC" ascii //weight: 5
        $x_2_5 = "protobuf-net" ascii //weight: 2
        $x_2_6 = "CreateDecryptor" ascii //weight: 2
        $x_2_7 = "ReadAllBytes" ascii //weight: 2
        $x_2_8 = "GZipStream" ascii //weight: 2
        $x_2_9 = "GetFolderPath" ascii //weight: 2
        $x_2_10 = "FromBase64String" ascii //weight: 2
        $x_2_11 = "set_UseShellExecute" ascii //weight: 2
        $x_2_12 = "set_IV" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_5_*) and 6 of ($x_2_*))) or
            ((1 of ($x_6_*) and 1 of ($x_5_*) and 8 of ($x_2_*))) or
            ((1 of ($x_6_*) and 2 of ($x_5_*) and 6 of ($x_2_*))) or
            ((1 of ($x_6_*) and 3 of ($x_5_*) and 3 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_PureRat_ABJ_2147973712_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/PureRat.ABJ!MTB"
        threat_id = "2147973712"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "PureRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "27"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {04 1f 1a 28 ?? 00 00 0a 0b 06 1f 1c 28 ?? 00 00 0a 7d ?? 00 00 04 06}  //weight: 6, accuracy: Low
        $x_5_2 = "m8DD" ascii //weight: 5
        $x_5_3 = "m8DE" ascii //weight: 5
        $x_5_4 = "m8DC" ascii //weight: 5
        $x_2_5 = "ProtoBuf.Serializers.IProtoTypeSerializer.HasCallbacks" ascii //weight: 2
        $x_2_6 = "CreateDecryptor" ascii //weight: 2
        $x_2_7 = "ReadAllBytes" ascii //weight: 2
        $x_2_8 = "GZipStream" ascii //weight: 2
        $x_2_9 = "GetFolderPath" ascii //weight: 2
        $x_2_10 = "FromBase64String" ascii //weight: 2
        $x_2_11 = "set_UseShellExecute" ascii //weight: 2
        $x_2_12 = "set_IV" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_5_*) and 6 of ($x_2_*))) or
            ((1 of ($x_6_*) and 1 of ($x_5_*) and 8 of ($x_2_*))) or
            ((1 of ($x_6_*) and 2 of ($x_5_*) and 6 of ($x_2_*))) or
            ((1 of ($x_6_*) and 3 of ($x_5_*) and 3 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_PureRat_ABK_2147973713_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/PureRat.ABK!MTB"
        threat_id = "2147973713"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "PureRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "27"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {02 00 04 28 ?? 06 00 06 20 01 00 00 00 7e ?? 02 00 04 7b ?? 02 00 04 3a}  //weight: 6, accuracy: Low
        $x_5_2 = "m8DD" ascii //weight: 5
        $x_5_3 = "m8DE" ascii //weight: 5
        $x_5_4 = "m8DC" ascii //weight: 5
        $x_2_5 = "protobuf-net" ascii //weight: 2
        $x_2_6 = "CreateDecryptor" ascii //weight: 2
        $x_2_7 = "ReadAllBytes" ascii //weight: 2
        $x_2_8 = "GZipStream" ascii //weight: 2
        $x_2_9 = "GetFolderPath" ascii //weight: 2
        $x_2_10 = "FromBase64String" ascii //weight: 2
        $x_2_11 = "set_UseShellExecute" ascii //weight: 2
        $x_2_12 = "set_IV" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_5_*) and 6 of ($x_2_*))) or
            ((1 of ($x_6_*) and 1 of ($x_5_*) and 8 of ($x_2_*))) or
            ((1 of ($x_6_*) and 2 of ($x_5_*) and 6 of ($x_2_*))) or
            ((1 of ($x_6_*) and 3 of ($x_5_*) and 3 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_PureRat_ABL_2147975771_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/PureRat.ABL!MTB"
        threat_id = "2147975771"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "PureRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "28"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {0f 00 06 02 7e ?? 06 00 04 28 fb 0e 00 06 7e ?? 06 00 04 28 ?? 0e 00 06 7e ?? 06 00 04 28}  //weight: 6, accuracy: Low
        $x_5_2 = "m8DD" ascii //weight: 5
        $x_5_3 = "m8DE" ascii //weight: 5
        $x_5_4 = "m8DC" ascii //weight: 5
        $x_3_5 = "protobuf-net" ascii //weight: 3
        $x_3_6 = "ProtoBuf.Serializers.IProtoTypeSerializer.HasCallbacks" ascii //weight: 3
        $x_2_7 = "CreateDecryptor" ascii //weight: 2
        $x_2_8 = "ReadAllBytes" ascii //weight: 2
        $x_2_9 = "GZipStream" ascii //weight: 2
        $x_2_10 = "GetFolderPath" ascii //weight: 2
        $x_2_11 = "FromBase64String" ascii //weight: 2
        $x_2_12 = "set_UseShellExecute" ascii //weight: 2
        $x_2_13 = "set_IV" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_5_*) and 2 of ($x_3_*) and 6 of ($x_2_*))) or
            ((3 of ($x_5_*) and 7 of ($x_2_*))) or
            ((3 of ($x_5_*) and 1 of ($x_3_*) and 5 of ($x_2_*))) or
            ((3 of ($x_5_*) and 2 of ($x_3_*) and 4 of ($x_2_*))) or
            ((1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_3_*) and 7 of ($x_2_*))) or
            ((1 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_3_*) and 6 of ($x_2_*))) or
            ((1 of ($x_6_*) and 2 of ($x_5_*) and 6 of ($x_2_*))) or
            ((1 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_3_*) and 5 of ($x_2_*))) or
            ((1 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_3_*) and 3 of ($x_2_*))) or
            ((1 of ($x_6_*) and 3 of ($x_5_*) and 4 of ($x_2_*))) or
            ((1 of ($x_6_*) and 3 of ($x_5_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((1 of ($x_6_*) and 3 of ($x_5_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_PureRat_ABM_2147976208_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/PureRat.ABM!MTB"
        threat_id = "2147976208"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "PureRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "27"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {02 00 04 28 ?? 07 00 06 20 00 00 00 00 7e 67 02 00 04 7b ?? 02 00 04 3a ?? ff ff ff 26 20 00 00 00 00 38 c1 ff ff ff 2a 7e}  //weight: 6, accuracy: Low
        $x_5_2 = "m8DD" ascii //weight: 5
        $x_5_3 = "m8DE" ascii //weight: 5
        $x_5_4 = "m8DC" ascii //weight: 5
        $x_2_5 = "protobuf-net" ascii //weight: 2
        $x_2_6 = "CreateDecryptor" ascii //weight: 2
        $x_2_7 = "ReadAllBytes" ascii //weight: 2
        $x_2_8 = "GZipStream" ascii //weight: 2
        $x_2_9 = "GetFolderPath" ascii //weight: 2
        $x_2_10 = "FromBase64String" ascii //weight: 2
        $x_2_11 = "set_UseShellExecute" ascii //weight: 2
        $x_2_12 = "set_IV" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_5_*) and 6 of ($x_2_*))) or
            ((1 of ($x_6_*) and 1 of ($x_5_*) and 8 of ($x_2_*))) or
            ((1 of ($x_6_*) and 2 of ($x_5_*) and 6 of ($x_2_*))) or
            ((1 of ($x_6_*) and 3 of ($x_5_*) and 3 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_PureRat_ABN_2147979468_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/PureRat.ABN!MTB"
        threat_id = "2147979468"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "PureRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "27"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {99 ff ff ff 28 ?? 03 00 06 20 04 00 00 00 [0-2] ff ff ff 28 ?? 02 00 06 20 01 00 00 00 7e ?? 02 00 04 7b}  //weight: 6, accuracy: Low
        $x_5_2 = "m8DD" ascii //weight: 5
        $x_5_3 = "m8DE" ascii //weight: 5
        $x_5_4 = "m8DC" ascii //weight: 5
        $x_2_5 = "protobuf-net" ascii //weight: 2
        $x_2_6 = "CreateDecryptor" ascii //weight: 2
        $x_2_7 = "ReadAllBytes" ascii //weight: 2
        $x_2_8 = "GZipStream" ascii //weight: 2
        $x_2_9 = "GetFolderPath" ascii //weight: 2
        $x_2_10 = "FromBase64String" ascii //weight: 2
        $x_2_11 = "set_UseShellExecute" ascii //weight: 2
        $x_2_12 = "set_IV" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_5_*) and 6 of ($x_2_*))) or
            ((1 of ($x_6_*) and 1 of ($x_5_*) and 8 of ($x_2_*))) or
            ((1 of ($x_6_*) and 2 of ($x_5_*) and 6 of ($x_2_*))) or
            ((1 of ($x_6_*) and 3 of ($x_5_*) and 3 of ($x_2_*))) or
            (all of ($x*))
        )
}

