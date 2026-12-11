// Generated from the public Steamworks SDK interface headers by the steam-gen tool; regenerate, do not edit.
use crate::steam_if::{Iface, M};

pub static ISTEAMUSER: Iface = Iface {
    class: "ISteamUser",
    version: "SteamUser023",
    methods: &[
        M {
            name: "GetHSteamUser",
            flat: "GetHSteamUser",
            msvc: 0,
            sig: "",
            ret: 'i',
        }, // 0
        M {
            name: "BLoggedOn",
            flat: "BLoggedOn",
            msvc: 1,
            sig: "",
            ret: 'b',
        }, // 1
        M {
            name: "GetSteamID",
            flat: "GetSteamID",
            msvc: 2,
            sig: "",
            ret: 'S',
        }, // 2
        M {
            name: "InitiateGameConnection_DEPRECATED",
            flat: "InitiateGameConnection_DEPRECATED",
            msvc: 3,
            sig: "piliib",
            ret: 'i',
        }, // 3
        M {
            name: "TerminateGameConnection_DEPRECATED",
            flat: "TerminateGameConnection_DEPRECATED",
            msvc: 4,
            sig: "ii",
            ret: 'v',
        }, // 4
        M {
            name: "TrackAppUsageEvent",
            flat: "TrackAppUsageEvent",
            msvc: 5,
            sig: "lip",
            ret: 'v',
        }, // 5
        M {
            name: "GetUserDataFolder",
            flat: "GetUserDataFolder",
            msvc: 6,
            sig: "pi",
            ret: 'b',
        }, // 6
        M {
            name: "StartVoiceRecording",
            flat: "StartVoiceRecording",
            msvc: 7,
            sig: "",
            ret: 'v',
        }, // 7
        M {
            name: "StopVoiceRecording",
            flat: "StopVoiceRecording",
            msvc: 8,
            sig: "",
            ret: 'v',
        }, // 8
        M {
            name: "GetAvailableVoice",
            flat: "GetAvailableVoice",
            msvc: 9,
            sig: "ppi",
            ret: 'i',
        }, // 9
        M {
            name: "GetVoice",
            flat: "GetVoice",
            msvc: 10,
            sig: "bpipbpipi",
            ret: 'i',
        }, // 10
        M {
            name: "DecompressVoice",
            flat: "DecompressVoice",
            msvc: 11,
            sig: "pipipi",
            ret: 'i',
        }, // 11
        M {
            name: "GetVoiceOptimalSampleRate",
            flat: "GetVoiceOptimalSampleRate",
            msvc: 12,
            sig: "",
            ret: 'i',
        }, // 12
        M {
            name: "GetAuthSessionTicket",
            flat: "GetAuthSessionTicket",
            msvc: 13,
            sig: "pipp",
            ret: 'i',
        }, // 13
        M {
            name: "GetAuthTicketForWebApi",
            flat: "GetAuthTicketForWebApi",
            msvc: 14,
            sig: "p",
            ret: 'i',
        }, // 14
        M {
            name: "BeginAuthSession",
            flat: "BeginAuthSession",
            msvc: 15,
            sig: "pil",
            ret: 'i',
        }, // 15
        M {
            name: "EndAuthSession",
            flat: "EndAuthSession",
            msvc: 16,
            sig: "l",
            ret: 'v',
        }, // 16
        M {
            name: "CancelAuthTicket",
            flat: "CancelAuthTicket",
            msvc: 17,
            sig: "i",
            ret: 'v',
        }, // 17
        M {
            name: "UserHasLicenseForApp",
            flat: "UserHasLicenseForApp",
            msvc: 18,
            sig: "li",
            ret: 'i',
        }, // 18
        M {
            name: "BIsBehindNAT",
            flat: "BIsBehindNAT",
            msvc: 19,
            sig: "",
            ret: 'b',
        }, // 19
        M {
            name: "AdvertiseGame",
            flat: "AdvertiseGame",
            msvc: 20,
            sig: "lii",
            ret: 'v',
        }, // 20
        M {
            name: "RequestEncryptedAppTicket",
            flat: "RequestEncryptedAppTicket",
            msvc: 21,
            sig: "pi",
            ret: 'l',
        }, // 21
        M {
            name: "GetEncryptedAppTicket",
            flat: "GetEncryptedAppTicket",
            msvc: 22,
            sig: "pip",
            ret: 'b',
        }, // 22
        M {
            name: "GetGameBadgeLevel",
            flat: "GetGameBadgeLevel",
            msvc: 23,
            sig: "ib",
            ret: 'i',
        }, // 23
        M {
            name: "GetPlayerSteamLevel",
            flat: "GetPlayerSteamLevel",
            msvc: 24,
            sig: "",
            ret: 'i',
        }, // 24
        M {
            name: "RequestStoreAuthURL",
            flat: "RequestStoreAuthURL",
            msvc: 25,
            sig: "p",
            ret: 'l',
        }, // 25
        M {
            name: "BIsPhoneVerified",
            flat: "BIsPhoneVerified",
            msvc: 26,
            sig: "",
            ret: 'b',
        }, // 26
        M {
            name: "BIsTwoFactorEnabled",
            flat: "BIsTwoFactorEnabled",
            msvc: 27,
            sig: "",
            ret: 'b',
        }, // 27
        M {
            name: "BIsPhoneIdentifying",
            flat: "BIsPhoneIdentifying",
            msvc: 28,
            sig: "",
            ret: 'b',
        }, // 28
        M {
            name: "BIsPhoneRequiringVerification",
            flat: "BIsPhoneRequiringVerification",
            msvc: 29,
            sig: "",
            ret: 'b',
        }, // 29
        M {
            name: "GetMarketEligibility",
            flat: "GetMarketEligibility",
            msvc: 30,
            sig: "",
            ret: 'l',
        }, // 30
        M {
            name: "GetDurationControl",
            flat: "GetDurationControl",
            msvc: 31,
            sig: "",
            ret: 'l',
        }, // 31
        M {
            name: "BSetDurationControlOnlineState",
            flat: "BSetDurationControlOnlineState",
            msvc: 32,
            sig: "i",
            ret: 'b',
        }, // 32
    ],
};

pub static ISTEAMUTILS: Iface = Iface {
    class: "ISteamUtils",
    version: "SteamUtils010",
    methods: &[
        M {
            name: "GetSecondsSinceAppActive",
            flat: "GetSecondsSinceAppActive",
            msvc: 0,
            sig: "",
            ret: 'i',
        }, // 0
        M {
            name: "GetSecondsSinceComputerActive",
            flat: "GetSecondsSinceComputerActive",
            msvc: 1,
            sig: "",
            ret: 'i',
        }, // 1
        M {
            name: "GetConnectedUniverse",
            flat: "GetConnectedUniverse",
            msvc: 2,
            sig: "",
            ret: 'i',
        }, // 2
        M {
            name: "GetServerRealTime",
            flat: "GetServerRealTime",
            msvc: 3,
            sig: "",
            ret: 'i',
        }, // 3
        M {
            name: "GetIPCountry",
            flat: "GetIPCountry",
            msvc: 4,
            sig: "",
            ret: 'c',
        }, // 4
        M {
            name: "GetImageSize",
            flat: "GetImageSize",
            msvc: 5,
            sig: "ipp",
            ret: 'b',
        }, // 5
        M {
            name: "GetImageRGBA",
            flat: "GetImageRGBA",
            msvc: 6,
            sig: "ipi",
            ret: 'b',
        }, // 6
        M {
            name: "GetCSERIPPort",
            flat: "GetCSERIPPort",
            msvc: 7,
            sig: "pp",
            ret: 'b',
        }, // 7
        M {
            name: "GetCurrentBatteryPower",
            flat: "GetCurrentBatteryPower",
            msvc: 8,
            sig: "",
            ret: 'i',
        }, // 8
        M {
            name: "GetAppID",
            flat: "GetAppID",
            msvc: 9,
            sig: "",
            ret: 'i',
        }, // 9
        M {
            name: "SetOverlayNotificationPosition",
            flat: "SetOverlayNotificationPosition",
            msvc: 10,
            sig: "i",
            ret: 'v',
        }, // 10
        M {
            name: "IsAPICallCompleted",
            flat: "IsAPICallCompleted",
            msvc: 11,
            sig: "lp",
            ret: 'b',
        }, // 11
        M {
            name: "GetAPICallFailureReason",
            flat: "GetAPICallFailureReason",
            msvc: 12,
            sig: "l",
            ret: 'i',
        }, // 12
        M {
            name: "GetAPICallResult",
            flat: "GetAPICallResult",
            msvc: 13,
            sig: "lpiip",
            ret: 'b',
        }, // 13
        M {
            name: "RunFrame",
            flat: "RunFrame",
            msvc: 14,
            sig: "",
            ret: 'v',
        }, // 14
        M {
            name: "GetIPCCallCount",
            flat: "GetIPCCallCount",
            msvc: 15,
            sig: "",
            ret: 'i',
        }, // 15
        M {
            name: "SetWarningMessageHook",
            flat: "SetWarningMessageHook",
            msvc: 16,
            sig: "h",
            ret: 'v',
        }, // 16
        M {
            name: "IsOverlayEnabled",
            flat: "IsOverlayEnabled",
            msvc: 17,
            sig: "",
            ret: 'b',
        }, // 17
        M {
            name: "BOverlayNeedsPresent",
            flat: "BOverlayNeedsPresent",
            msvc: 18,
            sig: "",
            ret: 'b',
        }, // 18
        M {
            name: "CheckFileSignature",
            flat: "CheckFileSignature",
            msvc: 19,
            sig: "p",
            ret: 'l',
        }, // 19
        M {
            name: "ShowGamepadTextInput",
            flat: "ShowGamepadTextInput",
            msvc: 20,
            sig: "iipip",
            ret: 'b',
        }, // 20
        M {
            name: "GetEnteredGamepadTextLength",
            flat: "GetEnteredGamepadTextLength",
            msvc: 21,
            sig: "",
            ret: 'i',
        }, // 21
        M {
            name: "GetEnteredGamepadTextInput",
            flat: "GetEnteredGamepadTextInput",
            msvc: 22,
            sig: "pi",
            ret: 'b',
        }, // 22
        M {
            name: "GetSteamUILanguage",
            flat: "GetSteamUILanguage",
            msvc: 23,
            sig: "",
            ret: 'c',
        }, // 23
        M {
            name: "IsSteamRunningInVR",
            flat: "IsSteamRunningInVR",
            msvc: 24,
            sig: "",
            ret: 'b',
        }, // 24
        M {
            name: "SetOverlayNotificationInset",
            flat: "SetOverlayNotificationInset",
            msvc: 25,
            sig: "ii",
            ret: 'v',
        }, // 25
        M {
            name: "IsSteamInBigPictureMode",
            flat: "IsSteamInBigPictureMode",
            msvc: 26,
            sig: "",
            ret: 'b',
        }, // 26
        M {
            name: "StartVRDashboard",
            flat: "StartVRDashboard",
            msvc: 27,
            sig: "",
            ret: 'v',
        }, // 27
        M {
            name: "IsVRHeadsetStreamingEnabled",
            flat: "IsVRHeadsetStreamingEnabled",
            msvc: 28,
            sig: "",
            ret: 'b',
        }, // 28
        M {
            name: "SetVRHeadsetStreamingEnabled",
            flat: "SetVRHeadsetStreamingEnabled",
            msvc: 29,
            sig: "b",
            ret: 'v',
        }, // 29
        M {
            name: "IsSteamChinaLauncher",
            flat: "IsSteamChinaLauncher",
            msvc: 30,
            sig: "",
            ret: 'b',
        }, // 30
        M {
            name: "InitFilterText",
            flat: "InitFilterText",
            msvc: 31,
            sig: "i",
            ret: 'b',
        }, // 31
        M {
            name: "FilterText",
            flat: "FilterText",
            msvc: 32,
            sig: "ilppi",
            ret: 'i',
        }, // 32
        M {
            name: "GetIPv6ConnectivityState",
            flat: "GetIPv6ConnectivityState",
            msvc: 33,
            sig: "i",
            ret: 'i',
        }, // 33
        M {
            name: "IsSteamRunningOnSteamDeck",
            flat: "IsSteamRunningOnSteamDeck",
            msvc: 34,
            sig: "",
            ret: 'b',
        }, // 34
        M {
            name: "ShowFloatingGamepadTextInput",
            flat: "ShowFloatingGamepadTextInput",
            msvc: 35,
            sig: "iiiii",
            ret: 'b',
        }, // 35
        M {
            name: "SetGameLauncherMode",
            flat: "SetGameLauncherMode",
            msvc: 36,
            sig: "b",
            ret: 'v',
        }, // 36
        M {
            name: "DismissFloatingGamepadTextInput",
            flat: "DismissFloatingGamepadTextInput",
            msvc: 37,
            sig: "",
            ret: 'b',
        }, // 37
        M {
            name: "DismissGamepadTextInput",
            flat: "DismissGamepadTextInput",
            msvc: 38,
            sig: "",
            ret: 'b',
        }, // 38
    ],
};

pub static ISTEAMFRIENDS: Iface = Iface {
    class: "ISteamFriends",
    version: "SteamFriends017",
    methods: &[
        M {
            name: "GetPersonaName",
            flat: "GetPersonaName",
            msvc: 0,
            sig: "",
            ret: 'c',
        }, // 0
        M {
            name: "SetPersonaName",
            flat: "SetPersonaName",
            msvc: 1,
            sig: "p",
            ret: 'l',
        }, // 1
        M {
            name: "GetPersonaState",
            flat: "GetPersonaState",
            msvc: 2,
            sig: "",
            ret: 'i',
        }, // 2
        M {
            name: "GetFriendCount",
            flat: "GetFriendCount",
            msvc: 3,
            sig: "i",
            ret: 'i',
        }, // 3
        M {
            name: "GetFriendByIndex",
            flat: "GetFriendByIndex",
            msvc: 4,
            sig: "ii",
            ret: 'S',
        }, // 4
        M {
            name: "GetFriendRelationship",
            flat: "GetFriendRelationship",
            msvc: 5,
            sig: "l",
            ret: 'i',
        }, // 5
        M {
            name: "GetFriendPersonaState",
            flat: "GetFriendPersonaState",
            msvc: 6,
            sig: "l",
            ret: 'i',
        }, // 6
        M {
            name: "GetFriendPersonaName",
            flat: "GetFriendPersonaName",
            msvc: 7,
            sig: "l",
            ret: 'c',
        }, // 7
        M {
            name: "GetFriendGamePlayed",
            flat: "GetFriendGamePlayed",
            msvc: 8,
            sig: "lp",
            ret: 'b',
        }, // 8
        M {
            name: "GetFriendPersonaNameHistory",
            flat: "GetFriendPersonaNameHistory",
            msvc: 9,
            sig: "li",
            ret: 'c',
        }, // 9
        M {
            name: "GetFriendSteamLevel",
            flat: "GetFriendSteamLevel",
            msvc: 10,
            sig: "l",
            ret: 'i',
        }, // 10
        M {
            name: "GetPlayerNickname",
            flat: "GetPlayerNickname",
            msvc: 11,
            sig: "l",
            ret: 'c',
        }, // 11
        M {
            name: "GetFriendsGroupCount",
            flat: "GetFriendsGroupCount",
            msvc: 12,
            sig: "",
            ret: 'i',
        }, // 12
        M {
            name: "GetFriendsGroupIDByIndex",
            flat: "GetFriendsGroupIDByIndex",
            msvc: 13,
            sig: "i",
            ret: 'i',
        }, // 13
        M {
            name: "GetFriendsGroupName",
            flat: "GetFriendsGroupName",
            msvc: 14,
            sig: "i",
            ret: 'c',
        }, // 14
        M {
            name: "GetFriendsGroupMembersCount",
            flat: "GetFriendsGroupMembersCount",
            msvc: 15,
            sig: "i",
            ret: 'i',
        }, // 15
        M {
            name: "GetFriendsGroupMembersList",
            flat: "GetFriendsGroupMembersList",
            msvc: 16,
            sig: "ipi",
            ret: 'v',
        }, // 16
        M {
            name: "HasFriend",
            flat: "HasFriend",
            msvc: 17,
            sig: "li",
            ret: 'b',
        }, // 17
        M {
            name: "GetClanCount",
            flat: "GetClanCount",
            msvc: 18,
            sig: "",
            ret: 'i',
        }, // 18
        M {
            name: "GetClanByIndex",
            flat: "GetClanByIndex",
            msvc: 19,
            sig: "i",
            ret: 'S',
        }, // 19
        M {
            name: "GetClanName",
            flat: "GetClanName",
            msvc: 20,
            sig: "l",
            ret: 'c',
        }, // 20
        M {
            name: "GetClanTag",
            flat: "GetClanTag",
            msvc: 21,
            sig: "l",
            ret: 'c',
        }, // 21
        M {
            name: "GetClanActivityCounts",
            flat: "GetClanActivityCounts",
            msvc: 22,
            sig: "lppp",
            ret: 'b',
        }, // 22
        M {
            name: "DownloadClanActivityCounts",
            flat: "DownloadClanActivityCounts",
            msvc: 23,
            sig: "pi",
            ret: 'l',
        }, // 23
        M {
            name: "GetFriendCountFromSource",
            flat: "GetFriendCountFromSource",
            msvc: 24,
            sig: "l",
            ret: 'i',
        }, // 24
        M {
            name: "GetFriendFromSourceByIndex",
            flat: "GetFriendFromSourceByIndex",
            msvc: 25,
            sig: "li",
            ret: 'S',
        }, // 25
        M {
            name: "IsUserInSource",
            flat: "IsUserInSource",
            msvc: 26,
            sig: "ll",
            ret: 'b',
        }, // 26
        M {
            name: "SetInGameVoiceSpeaking",
            flat: "SetInGameVoiceSpeaking",
            msvc: 27,
            sig: "lb",
            ret: 'v',
        }, // 27
        M {
            name: "ActivateGameOverlay",
            flat: "ActivateGameOverlay",
            msvc: 28,
            sig: "p",
            ret: 'v',
        }, // 28
        M {
            name: "ActivateGameOverlayToUser",
            flat: "ActivateGameOverlayToUser",
            msvc: 29,
            sig: "pl",
            ret: 'v',
        }, // 29
        M {
            name: "ActivateGameOverlayToWebPage",
            flat: "ActivateGameOverlayToWebPage",
            msvc: 30,
            sig: "pi",
            ret: 'v',
        }, // 30
        M {
            name: "ActivateGameOverlayToStore",
            flat: "ActivateGameOverlayToStore",
            msvc: 31,
            sig: "ii",
            ret: 'v',
        }, // 31
        M {
            name: "SetPlayedWith",
            flat: "SetPlayedWith",
            msvc: 32,
            sig: "l",
            ret: 'v',
        }, // 32
        M {
            name: "ActivateGameOverlayInviteDialog",
            flat: "ActivateGameOverlayInviteDialog",
            msvc: 33,
            sig: "l",
            ret: 'v',
        }, // 33
        M {
            name: "GetSmallFriendAvatar",
            flat: "GetSmallFriendAvatar",
            msvc: 34,
            sig: "l",
            ret: 'i',
        }, // 34
        M {
            name: "GetMediumFriendAvatar",
            flat: "GetMediumFriendAvatar",
            msvc: 35,
            sig: "l",
            ret: 'i',
        }, // 35
        M {
            name: "GetLargeFriendAvatar",
            flat: "GetLargeFriendAvatar",
            msvc: 36,
            sig: "l",
            ret: 'i',
        }, // 36
        M {
            name: "RequestUserInformation",
            flat: "RequestUserInformation",
            msvc: 37,
            sig: "lb",
            ret: 'b',
        }, // 37
        M {
            name: "RequestClanOfficerList",
            flat: "RequestClanOfficerList",
            msvc: 38,
            sig: "l",
            ret: 'l',
        }, // 38
        M {
            name: "GetClanOwner",
            flat: "GetClanOwner",
            msvc: 39,
            sig: "l",
            ret: 'S',
        }, // 39
        M {
            name: "GetClanOfficerCount",
            flat: "GetClanOfficerCount",
            msvc: 40,
            sig: "l",
            ret: 'i',
        }, // 40
        M {
            name: "GetClanOfficerByIndex",
            flat: "GetClanOfficerByIndex",
            msvc: 41,
            sig: "li",
            ret: 'S',
        }, // 41
        M {
            name: "GetUserRestrictions",
            flat: "GetUserRestrictions",
            msvc: 42,
            sig: "",
            ret: 'i',
        }, // 42
        M {
            name: "SetRichPresence",
            flat: "SetRichPresence",
            msvc: 43,
            sig: "pp",
            ret: 'b',
        }, // 43
        M {
            name: "ClearRichPresence",
            flat: "ClearRichPresence",
            msvc: 44,
            sig: "",
            ret: 'v',
        }, // 44
        M {
            name: "GetFriendRichPresence",
            flat: "GetFriendRichPresence",
            msvc: 45,
            sig: "lp",
            ret: 'c',
        }, // 45
        M {
            name: "GetFriendRichPresenceKeyCount",
            flat: "GetFriendRichPresenceKeyCount",
            msvc: 46,
            sig: "l",
            ret: 'i',
        }, // 46
        M {
            name: "GetFriendRichPresenceKeyByIndex",
            flat: "GetFriendRichPresenceKeyByIndex",
            msvc: 47,
            sig: "li",
            ret: 'c',
        }, // 47
        M {
            name: "RequestFriendRichPresence",
            flat: "RequestFriendRichPresence",
            msvc: 48,
            sig: "l",
            ret: 'v',
        }, // 48
        M {
            name: "InviteUserToGame",
            flat: "InviteUserToGame",
            msvc: 49,
            sig: "lp",
            ret: 'b',
        }, // 49
        M {
            name: "GetCoplayFriendCount",
            flat: "GetCoplayFriendCount",
            msvc: 50,
            sig: "",
            ret: 'i',
        }, // 50
        M {
            name: "GetCoplayFriend",
            flat: "GetCoplayFriend",
            msvc: 51,
            sig: "i",
            ret: 'S',
        }, // 51
        M {
            name: "GetFriendCoplayTime",
            flat: "GetFriendCoplayTime",
            msvc: 52,
            sig: "l",
            ret: 'i',
        }, // 52
        M {
            name: "GetFriendCoplayGame",
            flat: "GetFriendCoplayGame",
            msvc: 53,
            sig: "l",
            ret: 'i',
        }, // 53
        M {
            name: "JoinClanChatRoom",
            flat: "JoinClanChatRoom",
            msvc: 54,
            sig: "l",
            ret: 'l',
        }, // 54
        M {
            name: "LeaveClanChatRoom",
            flat: "LeaveClanChatRoom",
            msvc: 55,
            sig: "l",
            ret: 'b',
        }, // 55
        M {
            name: "GetClanChatMemberCount",
            flat: "GetClanChatMemberCount",
            msvc: 56,
            sig: "l",
            ret: 'i',
        }, // 56
        M {
            name: "GetChatMemberByIndex",
            flat: "GetChatMemberByIndex",
            msvc: 57,
            sig: "li",
            ret: 'S',
        }, // 57
        M {
            name: "SendClanChatMessage",
            flat: "SendClanChatMessage",
            msvc: 58,
            sig: "lp",
            ret: 'b',
        }, // 58
        M {
            name: "GetClanChatMessage",
            flat: "GetClanChatMessage",
            msvc: 59,
            sig: "lipipp",
            ret: 'i',
        }, // 59
        M {
            name: "IsClanChatAdmin",
            flat: "IsClanChatAdmin",
            msvc: 60,
            sig: "ll",
            ret: 'b',
        }, // 60
        M {
            name: "IsClanChatWindowOpenInSteam",
            flat: "IsClanChatWindowOpenInSteam",
            msvc: 61,
            sig: "l",
            ret: 'b',
        }, // 61
        M {
            name: "OpenClanChatWindowInSteam",
            flat: "OpenClanChatWindowInSteam",
            msvc: 62,
            sig: "l",
            ret: 'b',
        }, // 62
        M {
            name: "CloseClanChatWindowInSteam",
            flat: "CloseClanChatWindowInSteam",
            msvc: 63,
            sig: "l",
            ret: 'b',
        }, // 63
        M {
            name: "SetListenForFriendsMessages",
            flat: "SetListenForFriendsMessages",
            msvc: 64,
            sig: "b",
            ret: 'b',
        }, // 64
        M {
            name: "ReplyToFriendMessage",
            flat: "ReplyToFriendMessage",
            msvc: 65,
            sig: "lp",
            ret: 'b',
        }, // 65
        M {
            name: "GetFriendMessage",
            flat: "GetFriendMessage",
            msvc: 66,
            sig: "lipip",
            ret: 'i',
        }, // 66
        M {
            name: "GetFollowerCount",
            flat: "GetFollowerCount",
            msvc: 67,
            sig: "l",
            ret: 'l',
        }, // 67
        M {
            name: "IsFollowing",
            flat: "IsFollowing",
            msvc: 68,
            sig: "l",
            ret: 'l',
        }, // 68
        M {
            name: "EnumerateFollowingList",
            flat: "EnumerateFollowingList",
            msvc: 69,
            sig: "i",
            ret: 'l',
        }, // 69
        M {
            name: "IsClanPublic",
            flat: "IsClanPublic",
            msvc: 70,
            sig: "l",
            ret: 'b',
        }, // 70
        M {
            name: "IsClanOfficialGameGroup",
            flat: "IsClanOfficialGameGroup",
            msvc: 71,
            sig: "l",
            ret: 'b',
        }, // 71
        M {
            name: "GetNumChatsWithUnreadPriorityMessages",
            flat: "GetNumChatsWithUnreadPriorityMessages",
            msvc: 72,
            sig: "",
            ret: 'i',
        }, // 72
        M {
            name: "ActivateGameOverlayRemotePlayTogetherInviteDialog",
            flat: "ActivateGameOverlayRemotePlayTogetherInviteDialog",
            msvc: 73,
            sig: "l",
            ret: 'v',
        }, // 73
        M {
            name: "RegisterProtocolInOverlayBrowser",
            flat: "RegisterProtocolInOverlayBrowser",
            msvc: 74,
            sig: "p",
            ret: 'b',
        }, // 74
        M {
            name: "ActivateGameOverlayInviteDialogConnectString",
            flat: "ActivateGameOverlayInviteDialogConnectString",
            msvc: 75,
            sig: "p",
            ret: 'v',
        }, // 75
        M {
            name: "RequestEquippedProfileItems",
            flat: "RequestEquippedProfileItems",
            msvc: 76,
            sig: "l",
            ret: 'l',
        }, // 76
        M {
            name: "BHasEquippedProfileItem",
            flat: "BHasEquippedProfileItem",
            msvc: 77,
            sig: "li",
            ret: 'b',
        }, // 77
        M {
            name: "GetProfileItemPropertyString",
            flat: "GetProfileItemPropertyString",
            msvc: 78,
            sig: "lii",
            ret: 'c',
        }, // 78
        M {
            name: "GetProfileItemPropertyUint",
            flat: "GetProfileItemPropertyUint",
            msvc: 79,
            sig: "lii",
            ret: 'i',
        }, // 79
    ],
};

pub static ISTEAMAPPS: Iface = Iface {
    class: "ISteamApps",
    version: "STEAMAPPS_INTERFACE_VERSION008",
    methods: &[
        M {
            name: "BIsSubscribed",
            flat: "BIsSubscribed",
            msvc: 0,
            sig: "",
            ret: 'b',
        }, // 0
        M {
            name: "BIsLowViolence",
            flat: "BIsLowViolence",
            msvc: 1,
            sig: "",
            ret: 'b',
        }, // 1
        M {
            name: "BIsCybercafe",
            flat: "BIsCybercafe",
            msvc: 2,
            sig: "",
            ret: 'b',
        }, // 2
        M {
            name: "BIsVACBanned",
            flat: "BIsVACBanned",
            msvc: 3,
            sig: "",
            ret: 'b',
        }, // 3
        M {
            name: "GetCurrentGameLanguage",
            flat: "GetCurrentGameLanguage",
            msvc: 4,
            sig: "",
            ret: 'c',
        }, // 4
        M {
            name: "GetAvailableGameLanguages",
            flat: "GetAvailableGameLanguages",
            msvc: 5,
            sig: "",
            ret: 'c',
        }, // 5
        M {
            name: "BIsSubscribedApp",
            flat: "BIsSubscribedApp",
            msvc: 6,
            sig: "i",
            ret: 'b',
        }, // 6
        M {
            name: "BIsDlcInstalled",
            flat: "BIsDlcInstalled",
            msvc: 7,
            sig: "i",
            ret: 'b',
        }, // 7
        M {
            name: "GetEarliestPurchaseUnixTime",
            flat: "GetEarliestPurchaseUnixTime",
            msvc: 8,
            sig: "i",
            ret: 'i',
        }, // 8
        M {
            name: "BIsSubscribedFromFreeWeekend",
            flat: "BIsSubscribedFromFreeWeekend",
            msvc: 9,
            sig: "",
            ret: 'b',
        }, // 9
        M {
            name: "GetDLCCount",
            flat: "GetDLCCount",
            msvc: 10,
            sig: "",
            ret: 'i',
        }, // 10
        M {
            name: "BGetDLCDataByIndex",
            flat: "BGetDLCDataByIndex",
            msvc: 11,
            sig: "ipppi",
            ret: 'b',
        }, // 11
        M {
            name: "InstallDLC",
            flat: "InstallDLC",
            msvc: 12,
            sig: "i",
            ret: 'v',
        }, // 12
        M {
            name: "UninstallDLC",
            flat: "UninstallDLC",
            msvc: 13,
            sig: "i",
            ret: 'v',
        }, // 13
        M {
            name: "RequestAppProofOfPurchaseKey",
            flat: "RequestAppProofOfPurchaseKey",
            msvc: 14,
            sig: "i",
            ret: 'v',
        }, // 14
        M {
            name: "GetCurrentBetaName",
            flat: "GetCurrentBetaName",
            msvc: 15,
            sig: "pi",
            ret: 'b',
        }, // 15
        M {
            name: "MarkContentCorrupt",
            flat: "MarkContentCorrupt",
            msvc: 16,
            sig: "b",
            ret: 'b',
        }, // 16
        M {
            name: "GetInstalledDepots",
            flat: "GetInstalledDepots",
            msvc: 17,
            sig: "ipi",
            ret: 'i',
        }, // 17
        M {
            name: "GetAppInstallDir",
            flat: "GetAppInstallDir",
            msvc: 18,
            sig: "ipi",
            ret: 'i',
        }, // 18
        M {
            name: "BIsAppInstalled",
            flat: "BIsAppInstalled",
            msvc: 19,
            sig: "i",
            ret: 'b',
        }, // 19
        M {
            name: "GetAppOwner",
            flat: "GetAppOwner",
            msvc: 20,
            sig: "",
            ret: 'S',
        }, // 20
        M {
            name: "GetLaunchQueryParam",
            flat: "GetLaunchQueryParam",
            msvc: 21,
            sig: "p",
            ret: 'c',
        }, // 21
        M {
            name: "GetDlcDownloadProgress",
            flat: "GetDlcDownloadProgress",
            msvc: 22,
            sig: "ipp",
            ret: 'b',
        }, // 22
        M {
            name: "GetAppBuildId",
            flat: "GetAppBuildId",
            msvc: 23,
            sig: "",
            ret: 'i',
        }, // 23
        M {
            name: "RequestAllProofOfPurchaseKeys",
            flat: "RequestAllProofOfPurchaseKeys",
            msvc: 24,
            sig: "",
            ret: 'v',
        }, // 24
        M {
            name: "GetFileDetails",
            flat: "GetFileDetails",
            msvc: 25,
            sig: "p",
            ret: 'l',
        }, // 25
        M {
            name: "GetLaunchCommandLine",
            flat: "GetLaunchCommandLine",
            msvc: 26,
            sig: "pi",
            ret: 'i',
        }, // 26
        M {
            name: "BIsSubscribedFromFamilySharing",
            flat: "BIsSubscribedFromFamilySharing",
            msvc: 27,
            sig: "",
            ret: 'b',
        }, // 27
        M {
            name: "BIsTimedTrial",
            flat: "BIsTimedTrial",
            msvc: 28,
            sig: "pp",
            ret: 'b',
        }, // 28
        M {
            name: "SetDlcContext",
            flat: "SetDlcContext",
            msvc: 29,
            sig: "i",
            ret: 'b',
        }, // 29
    ],
};

pub static ISTEAMUSERSTATS: Iface = Iface {
    class: "ISteamUserStats",
    version: "STEAMUSERSTATS_INTERFACE_VERSION012",
    methods: &[
        M {
            name: "RequestCurrentStats",
            flat: "RequestCurrentStats",
            msvc: 0,
            sig: "",
            ret: 'b',
        }, // 0
        M {
            name: "GetStat",
            flat: "GetStatInt32",
            msvc: 2,
            sig: "pp",
            ret: 'b',
        }, // 1
        M {
            name: "GetStat",
            flat: "GetStatFloat",
            msvc: 1,
            sig: "pp",
            ret: 'b',
        }, // 2
        M {
            name: "SetStat",
            flat: "SetStatInt32",
            msvc: 4,
            sig: "pi",
            ret: 'b',
        }, // 3
        M {
            name: "SetStat",
            flat: "SetStatFloat",
            msvc: 3,
            sig: "pf",
            ret: 'b',
        }, // 4
        M {
            name: "UpdateAvgRateStat",
            flat: "UpdateAvgRateStat",
            msvc: 5,
            sig: "pfd",
            ret: 'b',
        }, // 5
        M {
            name: "GetAchievement",
            flat: "GetAchievement",
            msvc: 6,
            sig: "pp",
            ret: 'b',
        }, // 6
        M {
            name: "SetAchievement",
            flat: "SetAchievement",
            msvc: 7,
            sig: "p",
            ret: 'b',
        }, // 7
        M {
            name: "ClearAchievement",
            flat: "ClearAchievement",
            msvc: 8,
            sig: "p",
            ret: 'b',
        }, // 8
        M {
            name: "GetAchievementAndUnlockTime",
            flat: "GetAchievementAndUnlockTime",
            msvc: 9,
            sig: "ppp",
            ret: 'b',
        }, // 9
        M {
            name: "StoreStats",
            flat: "StoreStats",
            msvc: 10,
            sig: "",
            ret: 'b',
        }, // 10
        M {
            name: "GetAchievementIcon",
            flat: "GetAchievementIcon",
            msvc: 11,
            sig: "p",
            ret: 'i',
        }, // 11
        M {
            name: "GetAchievementDisplayAttribute",
            flat: "GetAchievementDisplayAttribute",
            msvc: 12,
            sig: "pp",
            ret: 'c',
        }, // 12
        M {
            name: "IndicateAchievementProgress",
            flat: "IndicateAchievementProgress",
            msvc: 13,
            sig: "pii",
            ret: 'b',
        }, // 13
        M {
            name: "GetNumAchievements",
            flat: "GetNumAchievements",
            msvc: 14,
            sig: "",
            ret: 'i',
        }, // 14
        M {
            name: "GetAchievementName",
            flat: "GetAchievementName",
            msvc: 15,
            sig: "i",
            ret: 'c',
        }, // 15
        M {
            name: "RequestUserStats",
            flat: "RequestUserStats",
            msvc: 16,
            sig: "l",
            ret: 'l',
        }, // 16
        M {
            name: "GetUserStat",
            flat: "GetUserStatInt32",
            msvc: 18,
            sig: "lpp",
            ret: 'b',
        }, // 17
        M {
            name: "GetUserStat",
            flat: "GetUserStatFloat",
            msvc: 17,
            sig: "lpp",
            ret: 'b',
        }, // 18
        M {
            name: "GetUserAchievement",
            flat: "GetUserAchievement",
            msvc: 19,
            sig: "lpp",
            ret: 'b',
        }, // 19
        M {
            name: "GetUserAchievementAndUnlockTime",
            flat: "GetUserAchievementAndUnlockTime",
            msvc: 20,
            sig: "lppp",
            ret: 'b',
        }, // 20
        M {
            name: "ResetAllStats",
            flat: "ResetAllStats",
            msvc: 21,
            sig: "b",
            ret: 'b',
        }, // 21
        M {
            name: "FindOrCreateLeaderboard",
            flat: "FindOrCreateLeaderboard",
            msvc: 22,
            sig: "pii",
            ret: 'l',
        }, // 22
        M {
            name: "FindLeaderboard",
            flat: "FindLeaderboard",
            msvc: 23,
            sig: "p",
            ret: 'l',
        }, // 23
        M {
            name: "GetLeaderboardName",
            flat: "GetLeaderboardName",
            msvc: 24,
            sig: "l",
            ret: 'c',
        }, // 24
        M {
            name: "GetLeaderboardEntryCount",
            flat: "GetLeaderboardEntryCount",
            msvc: 25,
            sig: "l",
            ret: 'i',
        }, // 25
        M {
            name: "GetLeaderboardSortMethod",
            flat: "GetLeaderboardSortMethod",
            msvc: 26,
            sig: "l",
            ret: 'i',
        }, // 26
        M {
            name: "GetLeaderboardDisplayType",
            flat: "GetLeaderboardDisplayType",
            msvc: 27,
            sig: "l",
            ret: 'i',
        }, // 27
        M {
            name: "DownloadLeaderboardEntries",
            flat: "DownloadLeaderboardEntries",
            msvc: 28,
            sig: "liii",
            ret: 'l',
        }, // 28
        M {
            name: "DownloadLeaderboardEntriesForUsers",
            flat: "DownloadLeaderboardEntriesForUsers",
            msvc: 29,
            sig: "lpi",
            ret: 'l',
        }, // 29
        M {
            name: "GetDownloadedLeaderboardEntry",
            flat: "GetDownloadedLeaderboardEntry",
            msvc: 30,
            sig: "lippi",
            ret: 'b',
        }, // 30
        M {
            name: "UploadLeaderboardScore",
            flat: "UploadLeaderboardScore",
            msvc: 31,
            sig: "liipi",
            ret: 'l',
        }, // 31
        M {
            name: "AttachLeaderboardUGC",
            flat: "AttachLeaderboardUGC",
            msvc: 32,
            sig: "ll",
            ret: 'l',
        }, // 32
        M {
            name: "GetNumberOfCurrentPlayers",
            flat: "GetNumberOfCurrentPlayers",
            msvc: 33,
            sig: "",
            ret: 'l',
        }, // 33
        M {
            name: "RequestGlobalAchievementPercentages",
            flat: "RequestGlobalAchievementPercentages",
            msvc: 34,
            sig: "",
            ret: 'l',
        }, // 34
        M {
            name: "GetMostAchievedAchievementInfo",
            flat: "GetMostAchievedAchievementInfo",
            msvc: 35,
            sig: "pipp",
            ret: 'i',
        }, // 35
        M {
            name: "GetNextMostAchievedAchievementInfo",
            flat: "GetNextMostAchievedAchievementInfo",
            msvc: 36,
            sig: "ipipp",
            ret: 'i',
        }, // 36
        M {
            name: "GetAchievementAchievedPercent",
            flat: "GetAchievementAchievedPercent",
            msvc: 37,
            sig: "pp",
            ret: 'b',
        }, // 37
        M {
            name: "RequestGlobalStats",
            flat: "RequestGlobalStats",
            msvc: 38,
            sig: "i",
            ret: 'l',
        }, // 38
        M {
            name: "GetGlobalStat",
            flat: "GetGlobalStatInt64",
            msvc: 40,
            sig: "pp",
            ret: 'b',
        }, // 39
        M {
            name: "GetGlobalStat",
            flat: "GetGlobalStatDouble",
            msvc: 39,
            sig: "pp",
            ret: 'b',
        }, // 40
        M {
            name: "GetGlobalStatHistory",
            flat: "GetGlobalStatHistoryInt64",
            msvc: 42,
            sig: "ppi",
            ret: 'i',
        }, // 41
        M {
            name: "GetGlobalStatHistory",
            flat: "GetGlobalStatHistoryDouble",
            msvc: 41,
            sig: "ppi",
            ret: 'i',
        }, // 42
        M {
            name: "GetAchievementProgressLimits",
            flat: "GetAchievementProgressLimitsInt32",
            msvc: 44,
            sig: "ppp",
            ret: 'b',
        }, // 43
        M {
            name: "GetAchievementProgressLimits",
            flat: "GetAchievementProgressLimitsFloat",
            msvc: 43,
            sig: "ppp",
            ret: 'b',
        }, // 44
    ],
};

pub static ISTEAMREMOTESTORAGE: Iface = Iface {
    class: "ISteamRemoteStorage",
    version: "STEAMREMOTESTORAGE_INTERFACE_VERSION016",
    methods: &[
        M {
            name: "FileWrite",
            flat: "FileWrite",
            msvc: 0,
            sig: "ppi",
            ret: 'b',
        }, // 0
        M {
            name: "FileRead",
            flat: "FileRead",
            msvc: 1,
            sig: "ppi",
            ret: 'i',
        }, // 1
        M {
            name: "FileWriteAsync",
            flat: "FileWriteAsync",
            msvc: 2,
            sig: "ppi",
            ret: 'l',
        }, // 2
        M {
            name: "FileReadAsync",
            flat: "FileReadAsync",
            msvc: 3,
            sig: "pii",
            ret: 'l',
        }, // 3
        M {
            name: "FileReadAsyncComplete",
            flat: "FileReadAsyncComplete",
            msvc: 4,
            sig: "lpi",
            ret: 'b',
        }, // 4
        M {
            name: "FileForget",
            flat: "FileForget",
            msvc: 5,
            sig: "p",
            ret: 'b',
        }, // 5
        M {
            name: "FileDelete",
            flat: "FileDelete",
            msvc: 6,
            sig: "p",
            ret: 'b',
        }, // 6
        M {
            name: "FileShare",
            flat: "FileShare",
            msvc: 7,
            sig: "p",
            ret: 'l',
        }, // 7
        M {
            name: "SetSyncPlatforms",
            flat: "SetSyncPlatforms",
            msvc: 8,
            sig: "pi",
            ret: 'b',
        }, // 8
        M {
            name: "FileWriteStreamOpen",
            flat: "FileWriteStreamOpen",
            msvc: 9,
            sig: "p",
            ret: 'l',
        }, // 9
        M {
            name: "FileWriteStreamWriteChunk",
            flat: "FileWriteStreamWriteChunk",
            msvc: 10,
            sig: "lpi",
            ret: 'b',
        }, // 10
        M {
            name: "FileWriteStreamClose",
            flat: "FileWriteStreamClose",
            msvc: 11,
            sig: "l",
            ret: 'b',
        }, // 11
        M {
            name: "FileWriteStreamCancel",
            flat: "FileWriteStreamCancel",
            msvc: 12,
            sig: "l",
            ret: 'b',
        }, // 12
        M {
            name: "FileExists",
            flat: "FileExists",
            msvc: 13,
            sig: "p",
            ret: 'b',
        }, // 13
        M {
            name: "FilePersisted",
            flat: "FilePersisted",
            msvc: 14,
            sig: "p",
            ret: 'b',
        }, // 14
        M {
            name: "GetFileSize",
            flat: "GetFileSize",
            msvc: 15,
            sig: "p",
            ret: 'i',
        }, // 15
        M {
            name: "GetFileTimestamp",
            flat: "GetFileTimestamp",
            msvc: 16,
            sig: "p",
            ret: 'l',
        }, // 16
        M {
            name: "GetSyncPlatforms",
            flat: "GetSyncPlatforms",
            msvc: 17,
            sig: "p",
            ret: 'i',
        }, // 17
        M {
            name: "GetFileCount",
            flat: "GetFileCount",
            msvc: 18,
            sig: "",
            ret: 'i',
        }, // 18
        M {
            name: "GetFileNameAndSize",
            flat: "GetFileNameAndSize",
            msvc: 19,
            sig: "ip",
            ret: 'c',
        }, // 19
        M {
            name: "GetQuota",
            flat: "GetQuota",
            msvc: 20,
            sig: "pp",
            ret: 'b',
        }, // 20
        M {
            name: "IsCloudEnabledForAccount",
            flat: "IsCloudEnabledForAccount",
            msvc: 21,
            sig: "",
            ret: 'b',
        }, // 21
        M {
            name: "IsCloudEnabledForApp",
            flat: "IsCloudEnabledForApp",
            msvc: 22,
            sig: "",
            ret: 'b',
        }, // 22
        M {
            name: "SetCloudEnabledForApp",
            flat: "SetCloudEnabledForApp",
            msvc: 23,
            sig: "b",
            ret: 'v',
        }, // 23
        M {
            name: "UGCDownload",
            flat: "UGCDownload",
            msvc: 24,
            sig: "li",
            ret: 'l',
        }, // 24
        M {
            name: "GetUGCDownloadProgress",
            flat: "GetUGCDownloadProgress",
            msvc: 25,
            sig: "lpp",
            ret: 'b',
        }, // 25
        M {
            name: "GetUGCDetails",
            flat: "GetUGCDetails",
            msvc: 26,
            sig: "lpppp",
            ret: 'b',
        }, // 26
        M {
            name: "UGCRead",
            flat: "UGCRead",
            msvc: 27,
            sig: "lpiii",
            ret: 'i',
        }, // 27
        M {
            name: "GetCachedUGCCount",
            flat: "GetCachedUGCCount",
            msvc: 28,
            sig: "",
            ret: 'i',
        }, // 28
        M {
            name: "GetCachedUGCHandle",
            flat: "GetCachedUGCHandle",
            msvc: 29,
            sig: "i",
            ret: 'l',
        }, // 29
        M {
            name: "PublishWorkshopFile",
            flat: "PublishWorkshopFile",
            msvc: 30,
            sig: "ppippipi",
            ret: 'l',
        }, // 30
        M {
            name: "CreatePublishedFileUpdateRequest",
            flat: "CreatePublishedFileUpdateRequest",
            msvc: 31,
            sig: "l",
            ret: 'l',
        }, // 31
        M {
            name: "UpdatePublishedFileFile",
            flat: "UpdatePublishedFileFile",
            msvc: 32,
            sig: "lp",
            ret: 'b',
        }, // 32
        M {
            name: "UpdatePublishedFilePreviewFile",
            flat: "UpdatePublishedFilePreviewFile",
            msvc: 33,
            sig: "lp",
            ret: 'b',
        }, // 33
        M {
            name: "UpdatePublishedFileTitle",
            flat: "UpdatePublishedFileTitle",
            msvc: 34,
            sig: "lp",
            ret: 'b',
        }, // 34
        M {
            name: "UpdatePublishedFileDescription",
            flat: "UpdatePublishedFileDescription",
            msvc: 35,
            sig: "lp",
            ret: 'b',
        }, // 35
        M {
            name: "UpdatePublishedFileVisibility",
            flat: "UpdatePublishedFileVisibility",
            msvc: 36,
            sig: "li",
            ret: 'b',
        }, // 36
        M {
            name: "UpdatePublishedFileTags",
            flat: "UpdatePublishedFileTags",
            msvc: 37,
            sig: "lp",
            ret: 'b',
        }, // 37
        M {
            name: "CommitPublishedFileUpdate",
            flat: "CommitPublishedFileUpdate",
            msvc: 38,
            sig: "l",
            ret: 'l',
        }, // 38
        M {
            name: "GetPublishedFileDetails",
            flat: "GetPublishedFileDetails",
            msvc: 39,
            sig: "li",
            ret: 'l',
        }, // 39
        M {
            name: "DeletePublishedFile",
            flat: "DeletePublishedFile",
            msvc: 40,
            sig: "l",
            ret: 'l',
        }, // 40
        M {
            name: "EnumerateUserPublishedFiles",
            flat: "EnumerateUserPublishedFiles",
            msvc: 41,
            sig: "i",
            ret: 'l',
        }, // 41
        M {
            name: "SubscribePublishedFile",
            flat: "SubscribePublishedFile",
            msvc: 42,
            sig: "l",
            ret: 'l',
        }, // 42
        M {
            name: "EnumerateUserSubscribedFiles",
            flat: "EnumerateUserSubscribedFiles",
            msvc: 43,
            sig: "i",
            ret: 'l',
        }, // 43
        M {
            name: "UnsubscribePublishedFile",
            flat: "UnsubscribePublishedFile",
            msvc: 44,
            sig: "l",
            ret: 'l',
        }, // 44
        M {
            name: "UpdatePublishedFileSetChangeDescription",
            flat: "UpdatePublishedFileSetChangeDescription",
            msvc: 45,
            sig: "lp",
            ret: 'b',
        }, // 45
        M {
            name: "GetPublishedItemVoteDetails",
            flat: "GetPublishedItemVoteDetails",
            msvc: 46,
            sig: "l",
            ret: 'l',
        }, // 46
        M {
            name: "UpdateUserPublishedItemVote",
            flat: "UpdateUserPublishedItemVote",
            msvc: 47,
            sig: "lb",
            ret: 'l',
        }, // 47
        M {
            name: "GetUserPublishedItemVoteDetails",
            flat: "GetUserPublishedItemVoteDetails",
            msvc: 48,
            sig: "l",
            ret: 'l',
        }, // 48
        M {
            name: "EnumerateUserSharedWorkshopFiles",
            flat: "EnumerateUserSharedWorkshopFiles",
            msvc: 49,
            sig: "lipp",
            ret: 'l',
        }, // 49
        M {
            name: "PublishVideo",
            flat: "PublishVideo",
            msvc: 50,
            sig: "ipppippip",
            ret: 'l',
        }, // 50
        M {
            name: "SetUserPublishedFileAction",
            flat: "SetUserPublishedFileAction",
            msvc: 51,
            sig: "li",
            ret: 'l',
        }, // 51
        M {
            name: "EnumeratePublishedFilesByUserAction",
            flat: "EnumeratePublishedFilesByUserAction",
            msvc: 52,
            sig: "ii",
            ret: 'l',
        }, // 52
        M {
            name: "EnumeratePublishedWorkshopFiles",
            flat: "EnumeratePublishedWorkshopFiles",
            msvc: 53,
            sig: "iiiipp",
            ret: 'l',
        }, // 53
        M {
            name: "UGCDownloadToLocation",
            flat: "UGCDownloadToLocation",
            msvc: 54,
            sig: "lpi",
            ret: 'l',
        }, // 54
        M {
            name: "GetLocalFileChangeCount",
            flat: "GetLocalFileChangeCount",
            msvc: 55,
            sig: "",
            ret: 'i',
        }, // 55
        M {
            name: "GetLocalFileChange",
            flat: "GetLocalFileChange",
            msvc: 56,
            sig: "ipp",
            ret: 'c',
        }, // 56
        M {
            name: "BeginFileWriteBatch",
            flat: "BeginFileWriteBatch",
            msvc: 57,
            sig: "",
            ret: 'b',
        }, // 57
        M {
            name: "EndFileWriteBatch",
            flat: "EndFileWriteBatch",
            msvc: 58,
            sig: "",
            ret: 'b',
        }, // 58
    ],
};

pub static ISTEAMCLIENT: Iface = Iface {
    class: "ISteamClient",
    version: "SteamClient020",
    methods: &[
        M {
            name: "CreateSteamPipe",
            flat: "CreateSteamPipe",
            msvc: 0,
            sig: "",
            ret: 'i',
        }, // 0
        M {
            name: "BReleaseSteamPipe",
            flat: "BReleaseSteamPipe",
            msvc: 1,
            sig: "i",
            ret: 'b',
        }, // 1
        M {
            name: "ConnectToGlobalUser",
            flat: "ConnectToGlobalUser",
            msvc: 2,
            sig: "i",
            ret: 'i',
        }, // 2
        M {
            name: "CreateLocalUser",
            flat: "CreateLocalUser",
            msvc: 3,
            sig: "pi",
            ret: 'i',
        }, // 3
        M {
            name: "ReleaseUser",
            flat: "ReleaseUser",
            msvc: 4,
            sig: "ii",
            ret: 'v',
        }, // 4
        M {
            name: "GetISteamUser",
            flat: "GetISteamUser",
            msvc: 5,
            sig: "iip",
            ret: 'I',
        }, // 5
        M {
            name: "GetISteamGameServer",
            flat: "GetISteamGameServer",
            msvc: 6,
            sig: "iip",
            ret: 'I',
        }, // 6
        M {
            name: "SetLocalIPBinding",
            flat: "SetLocalIPBinding",
            msvc: 7,
            sig: "pi",
            ret: 'v',
        }, // 7
        M {
            name: "GetISteamFriends",
            flat: "GetISteamFriends",
            msvc: 8,
            sig: "iip",
            ret: 'I',
        }, // 8
        M {
            name: "GetISteamUtils",
            flat: "GetISteamUtils",
            msvc: 9,
            sig: "ip",
            ret: 'I',
        }, // 9
        M {
            name: "GetISteamMatchmaking",
            flat: "GetISteamMatchmaking",
            msvc: 10,
            sig: "iip",
            ret: 'I',
        }, // 10
        M {
            name: "GetISteamMatchmakingServers",
            flat: "GetISteamMatchmakingServers",
            msvc: 11,
            sig: "iip",
            ret: 'I',
        }, // 11
        M {
            name: "GetISteamGenericInterface",
            flat: "GetISteamGenericInterface",
            msvc: 12,
            sig: "iip",
            ret: 'I',
        }, // 12
        M {
            name: "GetISteamUserStats",
            flat: "GetISteamUserStats",
            msvc: 13,
            sig: "iip",
            ret: 'I',
        }, // 13
        M {
            name: "GetISteamGameServerStats",
            flat: "GetISteamGameServerStats",
            msvc: 14,
            sig: "iip",
            ret: 'I',
        }, // 14
        M {
            name: "GetISteamApps",
            flat: "GetISteamApps",
            msvc: 15,
            sig: "iip",
            ret: 'I',
        }, // 15
        M {
            name: "GetISteamNetworking",
            flat: "GetISteamNetworking",
            msvc: 16,
            sig: "iip",
            ret: 'I',
        }, // 16
        M {
            name: "GetISteamRemoteStorage",
            flat: "GetISteamRemoteStorage",
            msvc: 17,
            sig: "iip",
            ret: 'I',
        }, // 17
        M {
            name: "GetISteamScreenshots",
            flat: "GetISteamScreenshots",
            msvc: 18,
            sig: "iip",
            ret: 'I',
        }, // 18
        M {
            name: "GetISteamGameSearch",
            flat: "GetISteamGameSearch",
            msvc: 19,
            sig: "iip",
            ret: 'I',
        }, // 19
        M {
            name: "RunFrame",
            flat: "RunFrame",
            msvc: 20,
            sig: "",
            ret: 'v',
        }, // 20
        M {
            name: "GetIPCCallCount",
            flat: "GetIPCCallCount",
            msvc: 21,
            sig: "",
            ret: 'i',
        }, // 21
        M {
            name: "SetWarningMessageHook",
            flat: "SetWarningMessageHook",
            msvc: 22,
            sig: "h",
            ret: 'v',
        }, // 22
        M {
            name: "BShutdownIfAllPipesClosed",
            flat: "BShutdownIfAllPipesClosed",
            msvc: 23,
            sig: "",
            ret: 'b',
        }, // 23
        M {
            name: "GetISteamHTTP",
            flat: "GetISteamHTTP",
            msvc: 24,
            sig: "iip",
            ret: 'I',
        }, // 24
        M {
            name: "DEPRECATED_GetISteamUnifiedMessages",
            flat: "DEPRECATED_GetISteamUnifiedMessages",
            msvc: 25,
            sig: "iip",
            ret: 'P',
        }, // 25
        M {
            name: "GetISteamController",
            flat: "GetISteamController",
            msvc: 26,
            sig: "iip",
            ret: 'I',
        }, // 26
        M {
            name: "GetISteamUGC",
            flat: "GetISteamUGC",
            msvc: 27,
            sig: "iip",
            ret: 'I',
        }, // 27
        M {
            name: "GetISteamAppList",
            flat: "GetISteamAppList",
            msvc: 28,
            sig: "iip",
            ret: 'I',
        }, // 28
        M {
            name: "GetISteamMusic",
            flat: "GetISteamMusic",
            msvc: 29,
            sig: "iip",
            ret: 'I',
        }, // 29
        M {
            name: "GetISteamMusicRemote",
            flat: "GetISteamMusicRemote",
            msvc: 30,
            sig: "iip",
            ret: 'I',
        }, // 30
        M {
            name: "GetISteamHTMLSurface",
            flat: "GetISteamHTMLSurface",
            msvc: 31,
            sig: "iip",
            ret: 'I',
        }, // 31
        M {
            name: "DEPRECATED_Set_SteamAPI_CPostAPIResultInProcess",
            flat: "DEPRECATED_Set_SteamAPI_CPostAPIResultInProcess",
            msvc: 32,
            sig: "H",
            ret: 'v',
        }, // 32
        M {
            name: "DEPRECATED_Remove_SteamAPI_CPostAPIResultInProcess",
            flat: "DEPRECATED_Remove_SteamAPI_CPostAPIResultInProcess",
            msvc: 33,
            sig: "H",
            ret: 'v',
        }, // 33
        M {
            name: "Set_SteamAPI_CCheckCallbackRegisteredInProcess",
            flat: "Set_SteamAPI_CCheckCallbackRegisteredInProcess",
            msvc: 34,
            sig: "H",
            ret: 'v',
        }, // 34
        M {
            name: "GetISteamInventory",
            flat: "GetISteamInventory",
            msvc: 35,
            sig: "iip",
            ret: 'I',
        }, // 35
        M {
            name: "GetISteamVideo",
            flat: "GetISteamVideo",
            msvc: 36,
            sig: "iip",
            ret: 'I',
        }, // 36
        M {
            name: "GetISteamParentalSettings",
            flat: "GetISteamParentalSettings",
            msvc: 37,
            sig: "iip",
            ret: 'I',
        }, // 37
        M {
            name: "GetISteamInput",
            flat: "GetISteamInput",
            msvc: 38,
            sig: "iip",
            ret: 'I',
        }, // 38
        M {
            name: "GetISteamParties",
            flat: "GetISteamParties",
            msvc: 39,
            sig: "iip",
            ret: 'I',
        }, // 39
        M {
            name: "GetISteamRemotePlay",
            flat: "GetISteamRemotePlay",
            msvc: 40,
            sig: "iip",
            ret: 'I',
        }, // 40
        M {
            name: "DestroyAllInterfaces",
            flat: "DestroyAllInterfaces",
            msvc: 41,
            sig: "",
            ret: 'v',
        }, // 41
    ],
};

pub static ISTEAMUGC: Iface = Iface {
    class: "ISteamUGC",
    version: "STEAMUGC_INTERFACE_VERSION017",
    methods: &[
        M {
            name: "CreateQueryUserUGCRequest",
            flat: "CreateQueryUserUGCRequest",
            msvc: 0,
            sig: "iiiiiii",
            ret: 'l',
        }, // 0
        M {
            name: "CreateQueryAllUGCRequest",
            flat: "CreateQueryAllUGCRequestPage",
            msvc: 2,
            sig: "iiiii",
            ret: 'l',
        }, // 1
        M {
            name: "CreateQueryAllUGCRequest",
            flat: "CreateQueryAllUGCRequestCursor",
            msvc: 1,
            sig: "iiiip",
            ret: 'l',
        }, // 2
        M {
            name: "CreateQueryUGCDetailsRequest",
            flat: "CreateQueryUGCDetailsRequest",
            msvc: 3,
            sig: "pi",
            ret: 'l',
        }, // 3
        M {
            name: "SendQueryUGCRequest",
            flat: "SendQueryUGCRequest",
            msvc: 4,
            sig: "l",
            ret: 'l',
        }, // 4
        M {
            name: "GetQueryUGCResult",
            flat: "GetQueryUGCResult",
            msvc: 5,
            sig: "lip",
            ret: 'b',
        }, // 5
        M {
            name: "GetQueryUGCNumTags",
            flat: "GetQueryUGCNumTags",
            msvc: 6,
            sig: "li",
            ret: 'i',
        }, // 6
        M {
            name: "GetQueryUGCTag",
            flat: "GetQueryUGCTag",
            msvc: 7,
            sig: "liipi",
            ret: 'b',
        }, // 7
        M {
            name: "GetQueryUGCTagDisplayName",
            flat: "GetQueryUGCTagDisplayName",
            msvc: 8,
            sig: "liipi",
            ret: 'b',
        }, // 8
        M {
            name: "GetQueryUGCPreviewURL",
            flat: "GetQueryUGCPreviewURL",
            msvc: 9,
            sig: "lipi",
            ret: 'b',
        }, // 9
        M {
            name: "GetQueryUGCMetadata",
            flat: "GetQueryUGCMetadata",
            msvc: 10,
            sig: "lipi",
            ret: 'b',
        }, // 10
        M {
            name: "GetQueryUGCChildren",
            flat: "GetQueryUGCChildren",
            msvc: 11,
            sig: "lipi",
            ret: 'b',
        }, // 11
        M {
            name: "GetQueryUGCStatistic",
            flat: "GetQueryUGCStatistic",
            msvc: 12,
            sig: "liip",
            ret: 'b',
        }, // 12
        M {
            name: "GetQueryUGCNumAdditionalPreviews",
            flat: "GetQueryUGCNumAdditionalPreviews",
            msvc: 13,
            sig: "li",
            ret: 'i',
        }, // 13
        M {
            name: "GetQueryUGCAdditionalPreview",
            flat: "GetQueryUGCAdditionalPreview",
            msvc: 14,
            sig: "liipipip",
            ret: 'b',
        }, // 14
        M {
            name: "GetQueryUGCNumKeyValueTags",
            flat: "GetQueryUGCNumKeyValueTags",
            msvc: 15,
            sig: "li",
            ret: 'i',
        }, // 15
        M {
            name: "GetQueryUGCKeyValueTag",
            flat: "GetQueryUGCKeyValueTag",
            msvc: 17,
            sig: "liipipi",
            ret: 'b',
        }, // 16
        M {
            name: "GetQueryUGCKeyValueTag",
            flat: "GetQueryFirstUGCKeyValueTag",
            msvc: 16,
            sig: "lippi",
            ret: 'b',
        }, // 17
        M {
            name: "GetQueryUGCContentDescriptors",
            flat: "GetQueryUGCContentDescriptors",
            msvc: 18,
            sig: "lipi",
            ret: 'i',
        }, // 18
        M {
            name: "ReleaseQueryUGCRequest",
            flat: "ReleaseQueryUGCRequest",
            msvc: 19,
            sig: "l",
            ret: 'b',
        }, // 19
        M {
            name: "AddRequiredTag",
            flat: "AddRequiredTag",
            msvc: 20,
            sig: "lp",
            ret: 'b',
        }, // 20
        M {
            name: "AddRequiredTagGroup",
            flat: "AddRequiredTagGroup",
            msvc: 21,
            sig: "lp",
            ret: 'b',
        }, // 21
        M {
            name: "AddExcludedTag",
            flat: "AddExcludedTag",
            msvc: 22,
            sig: "lp",
            ret: 'b',
        }, // 22
        M {
            name: "SetReturnOnlyIDs",
            flat: "SetReturnOnlyIDs",
            msvc: 23,
            sig: "lb",
            ret: 'b',
        }, // 23
        M {
            name: "SetReturnKeyValueTags",
            flat: "SetReturnKeyValueTags",
            msvc: 24,
            sig: "lb",
            ret: 'b',
        }, // 24
        M {
            name: "SetReturnLongDescription",
            flat: "SetReturnLongDescription",
            msvc: 25,
            sig: "lb",
            ret: 'b',
        }, // 25
        M {
            name: "SetReturnMetadata",
            flat: "SetReturnMetadata",
            msvc: 26,
            sig: "lb",
            ret: 'b',
        }, // 26
        M {
            name: "SetReturnChildren",
            flat: "SetReturnChildren",
            msvc: 27,
            sig: "lb",
            ret: 'b',
        }, // 27
        M {
            name: "SetReturnAdditionalPreviews",
            flat: "SetReturnAdditionalPreviews",
            msvc: 28,
            sig: "lb",
            ret: 'b',
        }, // 28
        M {
            name: "SetReturnTotalOnly",
            flat: "SetReturnTotalOnly",
            msvc: 29,
            sig: "lb",
            ret: 'b',
        }, // 29
        M {
            name: "SetReturnPlaytimeStats",
            flat: "SetReturnPlaytimeStats",
            msvc: 30,
            sig: "li",
            ret: 'b',
        }, // 30
        M {
            name: "SetLanguage",
            flat: "SetLanguage",
            msvc: 31,
            sig: "lp",
            ret: 'b',
        }, // 31
        M {
            name: "SetAllowCachedResponse",
            flat: "SetAllowCachedResponse",
            msvc: 32,
            sig: "li",
            ret: 'b',
        }, // 32
        M {
            name: "SetCloudFileNameFilter",
            flat: "SetCloudFileNameFilter",
            msvc: 33,
            sig: "lp",
            ret: 'b',
        }, // 33
        M {
            name: "SetMatchAnyTag",
            flat: "SetMatchAnyTag",
            msvc: 34,
            sig: "lb",
            ret: 'b',
        }, // 34
        M {
            name: "SetSearchText",
            flat: "SetSearchText",
            msvc: 35,
            sig: "lp",
            ret: 'b',
        }, // 35
        M {
            name: "SetRankedByTrendDays",
            flat: "SetRankedByTrendDays",
            msvc: 36,
            sig: "li",
            ret: 'b',
        }, // 36
        M {
            name: "SetTimeCreatedDateRange",
            flat: "SetTimeCreatedDateRange",
            msvc: 37,
            sig: "lii",
            ret: 'b',
        }, // 37
        M {
            name: "SetTimeUpdatedDateRange",
            flat: "SetTimeUpdatedDateRange",
            msvc: 38,
            sig: "lii",
            ret: 'b',
        }, // 38
        M {
            name: "AddRequiredKeyValueTag",
            flat: "AddRequiredKeyValueTag",
            msvc: 39,
            sig: "lpp",
            ret: 'b',
        }, // 39
        M {
            name: "RequestUGCDetails",
            flat: "RequestUGCDetails",
            msvc: 40,
            sig: "li",
            ret: 'l',
        }, // 40
        M {
            name: "CreateItem",
            flat: "CreateItem",
            msvc: 41,
            sig: "ii",
            ret: 'l',
        }, // 41
        M {
            name: "StartItemUpdate",
            flat: "StartItemUpdate",
            msvc: 42,
            sig: "il",
            ret: 'l',
        }, // 42
        M {
            name: "SetItemTitle",
            flat: "SetItemTitle",
            msvc: 43,
            sig: "lp",
            ret: 'b',
        }, // 43
        M {
            name: "SetItemDescription",
            flat: "SetItemDescription",
            msvc: 44,
            sig: "lp",
            ret: 'b',
        }, // 44
        M {
            name: "SetItemUpdateLanguage",
            flat: "SetItemUpdateLanguage",
            msvc: 45,
            sig: "lp",
            ret: 'b',
        }, // 45
        M {
            name: "SetItemMetadata",
            flat: "SetItemMetadata",
            msvc: 46,
            sig: "lp",
            ret: 'b',
        }, // 46
        M {
            name: "SetItemVisibility",
            flat: "SetItemVisibility",
            msvc: 47,
            sig: "li",
            ret: 'b',
        }, // 47
        M {
            name: "SetItemTags",
            flat: "SetItemTags",
            msvc: 48,
            sig: "lp",
            ret: 'b',
        }, // 48
        M {
            name: "SetItemContent",
            flat: "SetItemContent",
            msvc: 49,
            sig: "lp",
            ret: 'b',
        }, // 49
        M {
            name: "SetItemPreview",
            flat: "SetItemPreview",
            msvc: 50,
            sig: "lp",
            ret: 'b',
        }, // 50
        M {
            name: "SetAllowLegacyUpload",
            flat: "SetAllowLegacyUpload",
            msvc: 51,
            sig: "lb",
            ret: 'b',
        }, // 51
        M {
            name: "RemoveAllItemKeyValueTags",
            flat: "RemoveAllItemKeyValueTags",
            msvc: 52,
            sig: "l",
            ret: 'b',
        }, // 52
        M {
            name: "RemoveItemKeyValueTags",
            flat: "RemoveItemKeyValueTags",
            msvc: 53,
            sig: "lp",
            ret: 'b',
        }, // 53
        M {
            name: "AddItemKeyValueTag",
            flat: "AddItemKeyValueTag",
            msvc: 54,
            sig: "lpp",
            ret: 'b',
        }, // 54
        M {
            name: "AddItemPreviewFile",
            flat: "AddItemPreviewFile",
            msvc: 55,
            sig: "lpi",
            ret: 'b',
        }, // 55
        M {
            name: "AddItemPreviewVideo",
            flat: "AddItemPreviewVideo",
            msvc: 56,
            sig: "lp",
            ret: 'b',
        }, // 56
        M {
            name: "UpdateItemPreviewFile",
            flat: "UpdateItemPreviewFile",
            msvc: 57,
            sig: "lip",
            ret: 'b',
        }, // 57
        M {
            name: "UpdateItemPreviewVideo",
            flat: "UpdateItemPreviewVideo",
            msvc: 58,
            sig: "lip",
            ret: 'b',
        }, // 58
        M {
            name: "RemoveItemPreview",
            flat: "RemoveItemPreview",
            msvc: 59,
            sig: "li",
            ret: 'b',
        }, // 59
        M {
            name: "AddContentDescriptor",
            flat: "AddContentDescriptor",
            msvc: 60,
            sig: "li",
            ret: 'b',
        }, // 60
        M {
            name: "RemoveContentDescriptor",
            flat: "RemoveContentDescriptor",
            msvc: 61,
            sig: "li",
            ret: 'b',
        }, // 61
        M {
            name: "SubmitItemUpdate",
            flat: "SubmitItemUpdate",
            msvc: 62,
            sig: "lp",
            ret: 'l',
        }, // 62
        M {
            name: "GetItemUpdateProgress",
            flat: "GetItemUpdateProgress",
            msvc: 63,
            sig: "lpp",
            ret: 'i',
        }, // 63
        M {
            name: "SetUserItemVote",
            flat: "SetUserItemVote",
            msvc: 64,
            sig: "lb",
            ret: 'l',
        }, // 64
        M {
            name: "GetUserItemVote",
            flat: "GetUserItemVote",
            msvc: 65,
            sig: "l",
            ret: 'l',
        }, // 65
        M {
            name: "AddItemToFavorites",
            flat: "AddItemToFavorites",
            msvc: 66,
            sig: "il",
            ret: 'l',
        }, // 66
        M {
            name: "RemoveItemFromFavorites",
            flat: "RemoveItemFromFavorites",
            msvc: 67,
            sig: "il",
            ret: 'l',
        }, // 67
        M {
            name: "SubscribeItem",
            flat: "SubscribeItem",
            msvc: 68,
            sig: "l",
            ret: 'l',
        }, // 68
        M {
            name: "UnsubscribeItem",
            flat: "UnsubscribeItem",
            msvc: 69,
            sig: "l",
            ret: 'l',
        }, // 69
        M {
            name: "GetNumSubscribedItems",
            flat: "GetNumSubscribedItems",
            msvc: 70,
            sig: "",
            ret: 'i',
        }, // 70
        M {
            name: "GetSubscribedItems",
            flat: "GetSubscribedItems",
            msvc: 71,
            sig: "pi",
            ret: 'i',
        }, // 71
        M {
            name: "GetItemState",
            flat: "GetItemState",
            msvc: 72,
            sig: "l",
            ret: 'i',
        }, // 72
        M {
            name: "GetItemInstallInfo",
            flat: "GetItemInstallInfo",
            msvc: 73,
            sig: "lppip",
            ret: 'b',
        }, // 73
        M {
            name: "GetItemDownloadInfo",
            flat: "GetItemDownloadInfo",
            msvc: 74,
            sig: "lpp",
            ret: 'b',
        }, // 74
        M {
            name: "DownloadItem",
            flat: "DownloadItem",
            msvc: 75,
            sig: "lb",
            ret: 'b',
        }, // 75
        M {
            name: "BInitWorkshopForGameServer",
            flat: "BInitWorkshopForGameServer",
            msvc: 76,
            sig: "ip",
            ret: 'b',
        }, // 76
        M {
            name: "SuspendDownloads",
            flat: "SuspendDownloads",
            msvc: 77,
            sig: "b",
            ret: 'v',
        }, // 77
        M {
            name: "StartPlaytimeTracking",
            flat: "StartPlaytimeTracking",
            msvc: 78,
            sig: "pi",
            ret: 'l',
        }, // 78
        M {
            name: "StopPlaytimeTracking",
            flat: "StopPlaytimeTracking",
            msvc: 79,
            sig: "pi",
            ret: 'l',
        }, // 79
        M {
            name: "StopPlaytimeTrackingForAllItems",
            flat: "StopPlaytimeTrackingForAllItems",
            msvc: 80,
            sig: "",
            ret: 'l',
        }, // 80
        M {
            name: "AddDependency",
            flat: "AddDependency",
            msvc: 81,
            sig: "ll",
            ret: 'l',
        }, // 81
        M {
            name: "RemoveDependency",
            flat: "RemoveDependency",
            msvc: 82,
            sig: "ll",
            ret: 'l',
        }, // 82
        M {
            name: "AddAppDependency",
            flat: "AddAppDependency",
            msvc: 83,
            sig: "li",
            ret: 'l',
        }, // 83
        M {
            name: "RemoveAppDependency",
            flat: "RemoveAppDependency",
            msvc: 84,
            sig: "li",
            ret: 'l',
        }, // 84
        M {
            name: "GetAppDependencies",
            flat: "GetAppDependencies",
            msvc: 85,
            sig: "l",
            ret: 'l',
        }, // 85
        M {
            name: "DeleteItem",
            flat: "DeleteItem",
            msvc: 86,
            sig: "l",
            ret: 'l',
        }, // 86
        M {
            name: "ShowWorkshopEULA",
            flat: "ShowWorkshopEULA",
            msvc: 87,
            sig: "",
            ret: 'b',
        }, // 87
        M {
            name: "GetWorkshopEULAStatus",
            flat: "GetWorkshopEULAStatus",
            msvc: 88,
            sig: "",
            ret: 'l',
        }, // 88
    ],
};

pub static ISTEAMINPUT: Iface = Iface {
    class: "ISteamInput",
    version: "SteamInput006",
    methods: &[
        M {
            name: "Init",
            flat: "Init",
            msvc: 0,
            sig: "b",
            ret: 'b',
        }, // 0
        M {
            name: "Shutdown",
            flat: "Shutdown",
            msvc: 1,
            sig: "",
            ret: 'b',
        }, // 1
        M {
            name: "SetInputActionManifestFilePath",
            flat: "SetInputActionManifestFilePath",
            msvc: 2,
            sig: "p",
            ret: 'b',
        }, // 2
        M {
            name: "RunFrame",
            flat: "RunFrame",
            msvc: 3,
            sig: "b",
            ret: 'v',
        }, // 3
        M {
            name: "BWaitForData",
            flat: "BWaitForData",
            msvc: 4,
            sig: "bi",
            ret: 'b',
        }, // 4
        M {
            name: "BNewDataAvailable",
            flat: "BNewDataAvailable",
            msvc: 5,
            sig: "",
            ret: 'b',
        }, // 5
        M {
            name: "GetConnectedControllers",
            flat: "GetConnectedControllers",
            msvc: 6,
            sig: "p",
            ret: 'i',
        }, // 6
        M {
            name: "EnableDeviceCallbacks",
            flat: "EnableDeviceCallbacks",
            msvc: 7,
            sig: "",
            ret: 'v',
        }, // 7
        M {
            name: "EnableActionEventCallbacks",
            flat: "EnableActionEventCallbacks",
            msvc: 8,
            sig: "i",
            ret: 'v',
        }, // 8
        M {
            name: "GetActionSetHandle",
            flat: "GetActionSetHandle",
            msvc: 9,
            sig: "p",
            ret: 'l',
        }, // 9
        M {
            name: "ActivateActionSet",
            flat: "ActivateActionSet",
            msvc: 10,
            sig: "ll",
            ret: 'v',
        }, // 10
        M {
            name: "GetCurrentActionSet",
            flat: "GetCurrentActionSet",
            msvc: 11,
            sig: "l",
            ret: 'l',
        }, // 11
        M {
            name: "ActivateActionSetLayer",
            flat: "ActivateActionSetLayer",
            msvc: 12,
            sig: "ll",
            ret: 'v',
        }, // 12
        M {
            name: "DeactivateActionSetLayer",
            flat: "DeactivateActionSetLayer",
            msvc: 13,
            sig: "ll",
            ret: 'v',
        }, // 13
        M {
            name: "DeactivateAllActionSetLayers",
            flat: "DeactivateAllActionSetLayers",
            msvc: 14,
            sig: "l",
            ret: 'v',
        }, // 14
        M {
            name: "GetActiveActionSetLayers",
            flat: "GetActiveActionSetLayers",
            msvc: 15,
            sig: "lp",
            ret: 'i',
        }, // 15
        M {
            name: "GetDigitalActionHandle",
            flat: "GetDigitalActionHandle",
            msvc: 16,
            sig: "p",
            ret: 'l',
        }, // 16
        M {
            name: "GetDigitalActionData",
            flat: "GetDigitalActionData",
            msvc: 17,
            sig: "ll",
            ret: 'l',
        }, // 17
        M {
            name: "GetDigitalActionOrigins",
            flat: "GetDigitalActionOrigins",
            msvc: 18,
            sig: "lllp",
            ret: 'i',
        }, // 18
        M {
            name: "GetStringForDigitalActionName",
            flat: "GetStringForDigitalActionName",
            msvc: 19,
            sig: "l",
            ret: 'c',
        }, // 19
        M {
            name: "GetAnalogActionHandle",
            flat: "GetAnalogActionHandle",
            msvc: 20,
            sig: "p",
            ret: 'l',
        }, // 20
        M {
            name: "GetAnalogActionData",
            flat: "GetAnalogActionData",
            msvc: 21,
            sig: "ll",
            ret: 'T',
        }, // 21
        M {
            name: "GetAnalogActionOrigins",
            flat: "GetAnalogActionOrigins",
            msvc: 22,
            sig: "lllp",
            ret: 'i',
        }, // 22
        M {
            name: "GetGlyphPNGForActionOrigin",
            flat: "GetGlyphPNGForActionOrigin",
            msvc: 23,
            sig: "iii",
            ret: 'c',
        }, // 23
        M {
            name: "GetGlyphSVGForActionOrigin",
            flat: "GetGlyphSVGForActionOrigin",
            msvc: 24,
            sig: "ii",
            ret: 'c',
        }, // 24
        M {
            name: "GetGlyphForActionOrigin_Legacy",
            flat: "GetGlyphForActionOrigin_Legacy",
            msvc: 25,
            sig: "i",
            ret: 'c',
        }, // 25
        M {
            name: "GetStringForActionOrigin",
            flat: "GetStringForActionOrigin",
            msvc: 26,
            sig: "i",
            ret: 'c',
        }, // 26
        M {
            name: "GetStringForAnalogActionName",
            flat: "GetStringForAnalogActionName",
            msvc: 27,
            sig: "l",
            ret: 'c',
        }, // 27
        M {
            name: "StopAnalogActionMomentum",
            flat: "StopAnalogActionMomentum",
            msvc: 28,
            sig: "ll",
            ret: 'v',
        }, // 28
        M {
            name: "GetMotionData",
            flat: "GetMotionData",
            msvc: 29,
            sig: "l",
            ret: 'T',
        }, // 29
        M {
            name: "TriggerVibration",
            flat: "TriggerVibration",
            msvc: 30,
            sig: "lii",
            ret: 'v',
        }, // 30
        M {
            name: "TriggerVibrationExtended",
            flat: "TriggerVibrationExtended",
            msvc: 31,
            sig: "liiii",
            ret: 'v',
        }, // 31
        M {
            name: "TriggerSimpleHapticEvent",
            flat: "TriggerSimpleHapticEvent",
            msvc: 32,
            sig: "liiiii",
            ret: 'v',
        }, // 32
        M {
            name: "SetLEDColor",
            flat: "SetLEDColor",
            msvc: 33,
            sig: "liiii",
            ret: 'v',
        }, // 33
        M {
            name: "Legacy_TriggerHapticPulse",
            flat: "Legacy_TriggerHapticPulse",
            msvc: 34,
            sig: "lii",
            ret: 'v',
        }, // 34
        M {
            name: "Legacy_TriggerRepeatedHapticPulse",
            flat: "Legacy_TriggerRepeatedHapticPulse",
            msvc: 35,
            sig: "liiiii",
            ret: 'v',
        }, // 35
        M {
            name: "ShowBindingPanel",
            flat: "ShowBindingPanel",
            msvc: 36,
            sig: "l",
            ret: 'b',
        }, // 36
        M {
            name: "GetInputTypeForHandle",
            flat: "GetInputTypeForHandle",
            msvc: 37,
            sig: "l",
            ret: 'i',
        }, // 37
        M {
            name: "GetControllerForGamepadIndex",
            flat: "GetControllerForGamepadIndex",
            msvc: 38,
            sig: "i",
            ret: 'l',
        }, // 38
        M {
            name: "GetGamepadIndexForController",
            flat: "GetGamepadIndexForController",
            msvc: 39,
            sig: "l",
            ret: 'i',
        }, // 39
        M {
            name: "GetStringForXboxOrigin",
            flat: "GetStringForXboxOrigin",
            msvc: 40,
            sig: "i",
            ret: 'c',
        }, // 40
        M {
            name: "GetGlyphForXboxOrigin",
            flat: "GetGlyphForXboxOrigin",
            msvc: 41,
            sig: "i",
            ret: 'c',
        }, // 41
        M {
            name: "GetActionOriginFromXboxOrigin",
            flat: "GetActionOriginFromXboxOrigin",
            msvc: 42,
            sig: "li",
            ret: 'i',
        }, // 42
        M {
            name: "TranslateActionOrigin",
            flat: "TranslateActionOrigin",
            msvc: 43,
            sig: "ii",
            ret: 'i',
        }, // 43
        M {
            name: "GetDeviceBindingRevision",
            flat: "GetDeviceBindingRevision",
            msvc: 44,
            sig: "lpp",
            ret: 'b',
        }, // 44
        M {
            name: "GetRemotePlaySessionID",
            flat: "GetRemotePlaySessionID",
            msvc: 45,
            sig: "l",
            ret: 'i',
        }, // 45
        M {
            name: "GetSessionInputConfigurationSettings",
            flat: "GetSessionInputConfigurationSettings",
            msvc: 46,
            sig: "",
            ret: 'i',
        }, // 46
        M {
            name: "SetDualSenseTriggerEffect",
            flat: "SetDualSenseTriggerEffect",
            msvc: 47,
            sig: "lp",
            ret: 'v',
        }, // 47
    ],
};

pub static ISTEAMCONTROLLER: Iface = Iface {
    class: "ISteamController",
    version: "SteamController008",
    methods: &[
        M {
            name: "Init",
            flat: "Init",
            msvc: 0,
            sig: "",
            ret: 'b',
        }, // 0
        M {
            name: "Shutdown",
            flat: "Shutdown",
            msvc: 1,
            sig: "",
            ret: 'b',
        }, // 1
        M {
            name: "RunFrame",
            flat: "RunFrame",
            msvc: 2,
            sig: "",
            ret: 'v',
        }, // 2
        M {
            name: "GetConnectedControllers",
            flat: "GetConnectedControllers",
            msvc: 3,
            sig: "p",
            ret: 'i',
        }, // 3
        M {
            name: "GetActionSetHandle",
            flat: "GetActionSetHandle",
            msvc: 4,
            sig: "p",
            ret: 'l',
        }, // 4
        M {
            name: "ActivateActionSet",
            flat: "ActivateActionSet",
            msvc: 5,
            sig: "ll",
            ret: 'v',
        }, // 5
        M {
            name: "GetCurrentActionSet",
            flat: "GetCurrentActionSet",
            msvc: 6,
            sig: "l",
            ret: 'l',
        }, // 6
        M {
            name: "ActivateActionSetLayer",
            flat: "ActivateActionSetLayer",
            msvc: 7,
            sig: "ll",
            ret: 'v',
        }, // 7
        M {
            name: "DeactivateActionSetLayer",
            flat: "DeactivateActionSetLayer",
            msvc: 8,
            sig: "ll",
            ret: 'v',
        }, // 8
        M {
            name: "DeactivateAllActionSetLayers",
            flat: "DeactivateAllActionSetLayers",
            msvc: 9,
            sig: "l",
            ret: 'v',
        }, // 9
        M {
            name: "GetActiveActionSetLayers",
            flat: "GetActiveActionSetLayers",
            msvc: 10,
            sig: "lp",
            ret: 'i',
        }, // 10
        M {
            name: "GetDigitalActionHandle",
            flat: "GetDigitalActionHandle",
            msvc: 11,
            sig: "p",
            ret: 'l',
        }, // 11
        M {
            name: "GetDigitalActionData",
            flat: "GetDigitalActionData",
            msvc: 12,
            sig: "ll",
            ret: 'l',
        }, // 12
        M {
            name: "GetDigitalActionOrigins",
            flat: "GetDigitalActionOrigins",
            msvc: 13,
            sig: "lllp",
            ret: 'i',
        }, // 13
        M {
            name: "GetAnalogActionHandle",
            flat: "GetAnalogActionHandle",
            msvc: 14,
            sig: "p",
            ret: 'l',
        }, // 14
        M {
            name: "GetAnalogActionData",
            flat: "GetAnalogActionData",
            msvc: 15,
            sig: "ll",
            ret: 'T',
        }, // 15
        M {
            name: "GetAnalogActionOrigins",
            flat: "GetAnalogActionOrigins",
            msvc: 16,
            sig: "lllp",
            ret: 'i',
        }, // 16
        M {
            name: "GetGlyphForActionOrigin",
            flat: "GetGlyphForActionOrigin",
            msvc: 17,
            sig: "i",
            ret: 'c',
        }, // 17
        M {
            name: "GetStringForActionOrigin",
            flat: "GetStringForActionOrigin",
            msvc: 18,
            sig: "i",
            ret: 'c',
        }, // 18
        M {
            name: "StopAnalogActionMomentum",
            flat: "StopAnalogActionMomentum",
            msvc: 19,
            sig: "ll",
            ret: 'v',
        }, // 19
        M {
            name: "GetMotionData",
            flat: "GetMotionData",
            msvc: 20,
            sig: "l",
            ret: 'T',
        }, // 20
        M {
            name: "TriggerHapticPulse",
            flat: "TriggerHapticPulse",
            msvc: 21,
            sig: "lii",
            ret: 'v',
        }, // 21
        M {
            name: "TriggerRepeatedHapticPulse",
            flat: "TriggerRepeatedHapticPulse",
            msvc: 22,
            sig: "liiiii",
            ret: 'v',
        }, // 22
        M {
            name: "TriggerVibration",
            flat: "TriggerVibration",
            msvc: 23,
            sig: "lii",
            ret: 'v',
        }, // 23
        M {
            name: "SetLEDColor",
            flat: "SetLEDColor",
            msvc: 24,
            sig: "liiii",
            ret: 'v',
        }, // 24
        M {
            name: "ShowBindingPanel",
            flat: "ShowBindingPanel",
            msvc: 25,
            sig: "l",
            ret: 'b',
        }, // 25
        M {
            name: "GetInputTypeForHandle",
            flat: "GetInputTypeForHandle",
            msvc: 26,
            sig: "l",
            ret: 'i',
        }, // 26
        M {
            name: "GetControllerForGamepadIndex",
            flat: "GetControllerForGamepadIndex",
            msvc: 27,
            sig: "i",
            ret: 'l',
        }, // 27
        M {
            name: "GetGamepadIndexForController",
            flat: "GetGamepadIndexForController",
            msvc: 28,
            sig: "l",
            ret: 'i',
        }, // 28
        M {
            name: "GetStringForXboxOrigin",
            flat: "GetStringForXboxOrigin",
            msvc: 29,
            sig: "i",
            ret: 'c',
        }, // 29
        M {
            name: "GetGlyphForXboxOrigin",
            flat: "GetGlyphForXboxOrigin",
            msvc: 30,
            sig: "i",
            ret: 'c',
        }, // 30
        M {
            name: "GetActionOriginFromXboxOrigin",
            flat: "GetActionOriginFromXboxOrigin",
            msvc: 31,
            sig: "li",
            ret: 'i',
        }, // 31
        M {
            name: "TranslateActionOrigin",
            flat: "TranslateActionOrigin",
            msvc: 32,
            sig: "ii",
            ret: 'i',
        }, // 32
        M {
            name: "GetControllerBindingRevision",
            flat: "GetControllerBindingRevision",
            msvc: 33,
            sig: "lpp",
            ret: 'b',
        }, // 33
    ],
};

pub static ISTEAMHTTP: Iface = Iface {
    class: "ISteamHTTP",
    version: "STEAMHTTP_INTERFACE_VERSION003",
    methods: &[
        M {
            name: "CreateHTTPRequest",
            flat: "CreateHTTPRequest",
            msvc: 0,
            sig: "ip",
            ret: 'l',
        }, // 0
        M {
            name: "SetHTTPRequestContextValue",
            flat: "SetHTTPRequestContextValue",
            msvc: 1,
            sig: "ll",
            ret: 'b',
        }, // 1
        M {
            name: "SetHTTPRequestNetworkActivityTimeout",
            flat: "SetHTTPRequestNetworkActivityTimeout",
            msvc: 2,
            sig: "li",
            ret: 'b',
        }, // 2
        M {
            name: "SetHTTPRequestHeaderValue",
            flat: "SetHTTPRequestHeaderValue",
            msvc: 3,
            sig: "lpp",
            ret: 'b',
        }, // 3
        M {
            name: "SetHTTPRequestGetOrPostParameter",
            flat: "SetHTTPRequestGetOrPostParameter",
            msvc: 4,
            sig: "lpp",
            ret: 'b',
        }, // 4
        M {
            name: "SendHTTPRequest",
            flat: "SendHTTPRequest",
            msvc: 5,
            sig: "lp",
            ret: 'b',
        }, // 5
        M {
            name: "SendHTTPRequestAndStreamResponse",
            flat: "SendHTTPRequestAndStreamResponse",
            msvc: 6,
            sig: "lp",
            ret: 'b',
        }, // 6
        M {
            name: "DeferHTTPRequest",
            flat: "DeferHTTPRequest",
            msvc: 7,
            sig: "l",
            ret: 'b',
        }, // 7
        M {
            name: "PrioritizeHTTPRequest",
            flat: "PrioritizeHTTPRequest",
            msvc: 8,
            sig: "l",
            ret: 'b',
        }, // 8
        M {
            name: "GetHTTPResponseHeaderSize",
            flat: "GetHTTPResponseHeaderSize",
            msvc: 9,
            sig: "lpp",
            ret: 'b',
        }, // 9
        M {
            name: "GetHTTPResponseHeaderValue",
            flat: "GetHTTPResponseHeaderValue",
            msvc: 10,
            sig: "lppi",
            ret: 'b',
        }, // 10
        M {
            name: "GetHTTPResponseBodySize",
            flat: "GetHTTPResponseBodySize",
            msvc: 11,
            sig: "lp",
            ret: 'b',
        }, // 11
        M {
            name: "GetHTTPResponseBodyData",
            flat: "GetHTTPResponseBodyData",
            msvc: 12,
            sig: "lpi",
            ret: 'b',
        }, // 12
        M {
            name: "GetHTTPStreamingResponseBodyData",
            flat: "GetHTTPStreamingResponseBodyData",
            msvc: 13,
            sig: "lipi",
            ret: 'b',
        }, // 13
        M {
            name: "ReleaseHTTPRequest",
            flat: "ReleaseHTTPRequest",
            msvc: 14,
            sig: "l",
            ret: 'b',
        }, // 14
        M {
            name: "GetHTTPDownloadProgressPct",
            flat: "GetHTTPDownloadProgressPct",
            msvc: 15,
            sig: "lp",
            ret: 'b',
        }, // 15
        M {
            name: "SetHTTPRequestRawPostBody",
            flat: "SetHTTPRequestRawPostBody",
            msvc: 16,
            sig: "lppi",
            ret: 'b',
        }, // 16
        M {
            name: "CreateCookieContainer",
            flat: "CreateCookieContainer",
            msvc: 17,
            sig: "b",
            ret: 'l',
        }, // 17
        M {
            name: "ReleaseCookieContainer",
            flat: "ReleaseCookieContainer",
            msvc: 18,
            sig: "l",
            ret: 'b',
        }, // 18
        M {
            name: "SetCookie",
            flat: "SetCookie",
            msvc: 19,
            sig: "lppp",
            ret: 'b',
        }, // 19
        M {
            name: "SetHTTPRequestCookieContainer",
            flat: "SetHTTPRequestCookieContainer",
            msvc: 20,
            sig: "ll",
            ret: 'b',
        }, // 20
        M {
            name: "SetHTTPRequestUserAgentInfo",
            flat: "SetHTTPRequestUserAgentInfo",
            msvc: 21,
            sig: "lp",
            ret: 'b',
        }, // 21
        M {
            name: "SetHTTPRequestRequiresVerifiedCertificate",
            flat: "SetHTTPRequestRequiresVerifiedCertificate",
            msvc: 22,
            sig: "lb",
            ret: 'b',
        }, // 22
        M {
            name: "SetHTTPRequestAbsoluteTimeoutMS",
            flat: "SetHTTPRequestAbsoluteTimeoutMS",
            msvc: 23,
            sig: "li",
            ret: 'b',
        }, // 23
        M {
            name: "GetHTTPRequestWasTimedOut",
            flat: "GetHTTPRequestWasTimedOut",
            msvc: 24,
            sig: "lp",
            ret: 'b',
        }, // 24
    ],
};

pub static ISTEAMINVENTORY: Iface = Iface {
    class: "ISteamInventory",
    version: "STEAMINVENTORY_INTERFACE_V003",
    methods: &[
        M {
            name: "GetResultStatus",
            flat: "GetResultStatus",
            msvc: 0,
            sig: "l",
            ret: 'i',
        }, // 0
        M {
            name: "GetResultItems",
            flat: "GetResultItems",
            msvc: 1,
            sig: "lpp",
            ret: 'b',
        }, // 1
        M {
            name: "GetResultItemProperty",
            flat: "GetResultItemProperty",
            msvc: 2,
            sig: "lippp",
            ret: 'b',
        }, // 2
        M {
            name: "GetResultTimestamp",
            flat: "GetResultTimestamp",
            msvc: 3,
            sig: "l",
            ret: 'i',
        }, // 3
        M {
            name: "CheckResultSteamID",
            flat: "CheckResultSteamID",
            msvc: 4,
            sig: "ll",
            ret: 'b',
        }, // 4
        M {
            name: "DestroyResult",
            flat: "DestroyResult",
            msvc: 5,
            sig: "l",
            ret: 'v',
        }, // 5
        M {
            name: "GetAllItems",
            flat: "GetAllItems",
            msvc: 6,
            sig: "p",
            ret: 'b',
        }, // 6
        M {
            name: "GetItemsByID",
            flat: "GetItemsByID",
            msvc: 7,
            sig: "ppi",
            ret: 'b',
        }, // 7
        M {
            name: "SerializeResult",
            flat: "SerializeResult",
            msvc: 8,
            sig: "lpp",
            ret: 'b',
        }, // 8
        M {
            name: "DeserializeResult",
            flat: "DeserializeResult",
            msvc: 9,
            sig: "ppib",
            ret: 'b',
        }, // 9
        M {
            name: "GenerateItems",
            flat: "GenerateItems",
            msvc: 10,
            sig: "pppi",
            ret: 'b',
        }, // 10
        M {
            name: "GrantPromoItems",
            flat: "GrantPromoItems",
            msvc: 11,
            sig: "p",
            ret: 'b',
        }, // 11
        M {
            name: "AddPromoItem",
            flat: "AddPromoItem",
            msvc: 12,
            sig: "pi",
            ret: 'b',
        }, // 12
        M {
            name: "AddPromoItems",
            flat: "AddPromoItems",
            msvc: 13,
            sig: "ppi",
            ret: 'b',
        }, // 13
        M {
            name: "ConsumeItem",
            flat: "ConsumeItem",
            msvc: 14,
            sig: "pli",
            ret: 'b',
        }, // 14
        M {
            name: "ExchangeItems",
            flat: "ExchangeItems",
            msvc: 15,
            sig: "pppippi",
            ret: 'b',
        }, // 15
        M {
            name: "TransferItemQuantity",
            flat: "TransferItemQuantity",
            msvc: 16,
            sig: "plil",
            ret: 'b',
        }, // 16
        M {
            name: "SendItemDropHeartbeat",
            flat: "SendItemDropHeartbeat",
            msvc: 17,
            sig: "",
            ret: 'v',
        }, // 17
        M {
            name: "TriggerItemDrop",
            flat: "TriggerItemDrop",
            msvc: 18,
            sig: "pi",
            ret: 'b',
        }, // 18
        M {
            name: "TradeItems",
            flat: "TradeItems",
            msvc: 19,
            sig: "plppippi",
            ret: 'b',
        }, // 19
        M {
            name: "LoadItemDefinitions",
            flat: "LoadItemDefinitions",
            msvc: 20,
            sig: "",
            ret: 'b',
        }, // 20
        M {
            name: "GetItemDefinitionIDs",
            flat: "GetItemDefinitionIDs",
            msvc: 21,
            sig: "pp",
            ret: 'b',
        }, // 21
        M {
            name: "GetItemDefinitionProperty",
            flat: "GetItemDefinitionProperty",
            msvc: 22,
            sig: "ippp",
            ret: 'b',
        }, // 22
        M {
            name: "RequestEligiblePromoItemDefinitionsIDs",
            flat: "RequestEligiblePromoItemDefinitionsIDs",
            msvc: 23,
            sig: "l",
            ret: 'l',
        }, // 23
        M {
            name: "GetEligiblePromoItemDefinitionIDs",
            flat: "GetEligiblePromoItemDefinitionIDs",
            msvc: 24,
            sig: "lpp",
            ret: 'b',
        }, // 24
        M {
            name: "StartPurchase",
            flat: "StartPurchase",
            msvc: 25,
            sig: "ppi",
            ret: 'l',
        }, // 25
        M {
            name: "RequestPrices",
            flat: "RequestPrices",
            msvc: 26,
            sig: "",
            ret: 'l',
        }, // 26
        M {
            name: "GetNumItemsWithPrices",
            flat: "GetNumItemsWithPrices",
            msvc: 27,
            sig: "",
            ret: 'i',
        }, // 27
        M {
            name: "GetItemsWithPrices",
            flat: "GetItemsWithPrices",
            msvc: 28,
            sig: "pppi",
            ret: 'b',
        }, // 28
        M {
            name: "GetItemPrice",
            flat: "GetItemPrice",
            msvc: 29,
            sig: "ipp",
            ret: 'b',
        }, // 29
        M {
            name: "StartUpdateProperties",
            flat: "StartUpdateProperties",
            msvc: 30,
            sig: "",
            ret: 'l',
        }, // 30
        M {
            name: "RemoveProperty",
            flat: "RemoveProperty",
            msvc: 31,
            sig: "llp",
            ret: 'b',
        }, // 31
        M {
            name: "SetProperty",
            flat: "SetPropertyString",
            msvc: 35,
            sig: "llpp",
            ret: 'b',
        }, // 32
        M {
            name: "SetProperty",
            flat: "SetPropertyBool",
            msvc: 34,
            sig: "llpb",
            ret: 'b',
        }, // 33
        M {
            name: "SetProperty",
            flat: "SetPropertyInt64",
            msvc: 33,
            sig: "llpl",
            ret: 'b',
        }, // 34
        M {
            name: "SetProperty",
            flat: "SetPropertyFloat",
            msvc: 32,
            sig: "llpf",
            ret: 'b',
        }, // 35
        M {
            name: "SubmitUpdateProperties",
            flat: "SubmitUpdateProperties",
            msvc: 36,
            sig: "lp",
            ret: 'b',
        }, // 36
        M {
            name: "InspectItem",
            flat: "InspectItem",
            msvc: 37,
            sig: "pp",
            ret: 'b',
        }, // 37
    ],
};

pub static ISTEAMMUSIC: Iface = Iface {
    class: "ISteamMusic",
    version: "STEAMMUSIC_INTERFACE_VERSION001",
    methods: &[
        M {
            name: "BIsEnabled",
            flat: "BIsEnabled",
            msvc: 0,
            sig: "",
            ret: 'b',
        }, // 0
        M {
            name: "BIsPlaying",
            flat: "BIsPlaying",
            msvc: 1,
            sig: "",
            ret: 'b',
        }, // 1
        M {
            name: "GetPlaybackStatus",
            flat: "GetPlaybackStatus",
            msvc: 2,
            sig: "",
            ret: 'i',
        }, // 2
        M {
            name: "Play",
            flat: "Play",
            msvc: 3,
            sig: "",
            ret: 'v',
        }, // 3
        M {
            name: "Pause",
            flat: "Pause",
            msvc: 4,
            sig: "",
            ret: 'v',
        }, // 4
        M {
            name: "PlayPrevious",
            flat: "PlayPrevious",
            msvc: 5,
            sig: "",
            ret: 'v',
        }, // 5
        M {
            name: "PlayNext",
            flat: "PlayNext",
            msvc: 6,
            sig: "",
            ret: 'v',
        }, // 6
        M {
            name: "SetVolume",
            flat: "SetVolume",
            msvc: 7,
            sig: "f",
            ret: 'v',
        }, // 7
        M {
            name: "GetVolume",
            flat: "GetVolume",
            msvc: 8,
            sig: "",
            ret: 'f',
        }, // 8
    ],
};

pub static ISTEAMMUSICREMOTE: Iface = Iface {
    class: "ISteamMusicRemote",
    version: "STEAMMUSICREMOTE_INTERFACE_VERSION001",
    methods: &[
        M {
            name: "RegisterSteamMusicRemote",
            flat: "RegisterSteamMusicRemote",
            msvc: 0,
            sig: "p",
            ret: 'b',
        }, // 0
        M {
            name: "DeregisterSteamMusicRemote",
            flat: "DeregisterSteamMusicRemote",
            msvc: 1,
            sig: "",
            ret: 'b',
        }, // 1
        M {
            name: "BIsCurrentMusicRemote",
            flat: "BIsCurrentMusicRemote",
            msvc: 2,
            sig: "",
            ret: 'b',
        }, // 2
        M {
            name: "BActivationSuccess",
            flat: "BActivationSuccess",
            msvc: 3,
            sig: "b",
            ret: 'b',
        }, // 3
        M {
            name: "SetDisplayName",
            flat: "SetDisplayName",
            msvc: 4,
            sig: "p",
            ret: 'b',
        }, // 4
        M {
            name: "SetPNGIcon_64x64",
            flat: "SetPNGIcon_64x64",
            msvc: 5,
            sig: "pi",
            ret: 'b',
        }, // 5
        M {
            name: "EnablePlayPrevious",
            flat: "EnablePlayPrevious",
            msvc: 6,
            sig: "b",
            ret: 'b',
        }, // 6
        M {
            name: "EnablePlayNext",
            flat: "EnablePlayNext",
            msvc: 7,
            sig: "b",
            ret: 'b',
        }, // 7
        M {
            name: "EnableShuffled",
            flat: "EnableShuffled",
            msvc: 8,
            sig: "b",
            ret: 'b',
        }, // 8
        M {
            name: "EnableLooped",
            flat: "EnableLooped",
            msvc: 9,
            sig: "b",
            ret: 'b',
        }, // 9
        M {
            name: "EnableQueue",
            flat: "EnableQueue",
            msvc: 10,
            sig: "b",
            ret: 'b',
        }, // 10
        M {
            name: "EnablePlaylists",
            flat: "EnablePlaylists",
            msvc: 11,
            sig: "b",
            ret: 'b',
        }, // 11
        M {
            name: "UpdatePlaybackStatus",
            flat: "UpdatePlaybackStatus",
            msvc: 12,
            sig: "i",
            ret: 'b',
        }, // 12
        M {
            name: "UpdateShuffled",
            flat: "UpdateShuffled",
            msvc: 13,
            sig: "b",
            ret: 'b',
        }, // 13
        M {
            name: "UpdateLooped",
            flat: "UpdateLooped",
            msvc: 14,
            sig: "b",
            ret: 'b',
        }, // 14
        M {
            name: "UpdateVolume",
            flat: "UpdateVolume",
            msvc: 15,
            sig: "f",
            ret: 'b',
        }, // 15
        M {
            name: "CurrentEntryWillChange",
            flat: "CurrentEntryWillChange",
            msvc: 16,
            sig: "",
            ret: 'b',
        }, // 16
        M {
            name: "CurrentEntryIsAvailable",
            flat: "CurrentEntryIsAvailable",
            msvc: 17,
            sig: "b",
            ret: 'b',
        }, // 17
        M {
            name: "UpdateCurrentEntryText",
            flat: "UpdateCurrentEntryText",
            msvc: 18,
            sig: "p",
            ret: 'b',
        }, // 18
        M {
            name: "UpdateCurrentEntryElapsedSeconds",
            flat: "UpdateCurrentEntryElapsedSeconds",
            msvc: 19,
            sig: "i",
            ret: 'b',
        }, // 19
        M {
            name: "UpdateCurrentEntryCoverArt",
            flat: "UpdateCurrentEntryCoverArt",
            msvc: 20,
            sig: "pi",
            ret: 'b',
        }, // 20
        M {
            name: "CurrentEntryDidChange",
            flat: "CurrentEntryDidChange",
            msvc: 21,
            sig: "",
            ret: 'b',
        }, // 21
        M {
            name: "QueueWillChange",
            flat: "QueueWillChange",
            msvc: 22,
            sig: "",
            ret: 'b',
        }, // 22
        M {
            name: "ResetQueueEntries",
            flat: "ResetQueueEntries",
            msvc: 23,
            sig: "",
            ret: 'b',
        }, // 23
        M {
            name: "SetQueueEntry",
            flat: "SetQueueEntry",
            msvc: 24,
            sig: "iip",
            ret: 'b',
        }, // 24
        M {
            name: "SetCurrentQueueEntry",
            flat: "SetCurrentQueueEntry",
            msvc: 25,
            sig: "i",
            ret: 'b',
        }, // 25
        M {
            name: "QueueDidChange",
            flat: "QueueDidChange",
            msvc: 26,
            sig: "",
            ret: 'b',
        }, // 26
        M {
            name: "PlaylistWillChange",
            flat: "PlaylistWillChange",
            msvc: 27,
            sig: "",
            ret: 'b',
        }, // 27
        M {
            name: "ResetPlaylistEntries",
            flat: "ResetPlaylistEntries",
            msvc: 28,
            sig: "",
            ret: 'b',
        }, // 28
        M {
            name: "SetPlaylistEntry",
            flat: "SetPlaylistEntry",
            msvc: 29,
            sig: "iip",
            ret: 'b',
        }, // 29
        M {
            name: "SetCurrentPlaylistEntry",
            flat: "SetCurrentPlaylistEntry",
            msvc: 30,
            sig: "i",
            ret: 'b',
        }, // 30
        M {
            name: "PlaylistDidChange",
            flat: "PlaylistDidChange",
            msvc: 31,
            sig: "",
            ret: 'b',
        }, // 31
    ],
};

pub static ISTEAMSCREENSHOTS: Iface = Iface {
    class: "ISteamScreenshots",
    version: "STEAMSCREENSHOTS_INTERFACE_VERSION003",
    methods: &[
        M {
            name: "WriteScreenshot",
            flat: "WriteScreenshot",
            msvc: 0,
            sig: "piii",
            ret: 'l',
        }, // 0
        M {
            name: "AddScreenshotToLibrary",
            flat: "AddScreenshotToLibrary",
            msvc: 1,
            sig: "ppii",
            ret: 'l',
        }, // 1
        M {
            name: "TriggerScreenshot",
            flat: "TriggerScreenshot",
            msvc: 2,
            sig: "",
            ret: 'v',
        }, // 2
        M {
            name: "HookScreenshots",
            flat: "HookScreenshots",
            msvc: 3,
            sig: "b",
            ret: 'v',
        }, // 3
        M {
            name: "SetLocation",
            flat: "SetLocation",
            msvc: 4,
            sig: "lp",
            ret: 'b',
        }, // 4
        M {
            name: "TagUser",
            flat: "TagUser",
            msvc: 5,
            sig: "ll",
            ret: 'b',
        }, // 5
        M {
            name: "TagPublishedFile",
            flat: "TagPublishedFile",
            msvc: 6,
            sig: "ll",
            ret: 'b',
        }, // 6
        M {
            name: "IsScreenshotsHooked",
            flat: "IsScreenshotsHooked",
            msvc: 7,
            sig: "",
            ret: 'b',
        }, // 7
        M {
            name: "AddVRScreenshotToLibrary",
            flat: "AddVRScreenshotToLibrary",
            msvc: 8,
            sig: "ipp",
            ret: 'l',
        }, // 8
    ],
};

pub static ISTEAMPARENTALSETTINGS: Iface = Iface {
    class: "ISteamParentalSettings",
    version: "STEAMPARENTALSETTINGS_INTERFACE_VERSION001",
    methods: &[
        M {
            name: "BIsParentalLockEnabled",
            flat: "BIsParentalLockEnabled",
            msvc: 0,
            sig: "",
            ret: 'b',
        }, // 0
        M {
            name: "BIsParentalLockLocked",
            flat: "BIsParentalLockLocked",
            msvc: 1,
            sig: "",
            ret: 'b',
        }, // 1
        M {
            name: "BIsAppBlocked",
            flat: "BIsAppBlocked",
            msvc: 2,
            sig: "i",
            ret: 'b',
        }, // 2
        M {
            name: "BIsAppInBlockList",
            flat: "BIsAppInBlockList",
            msvc: 3,
            sig: "i",
            ret: 'b',
        }, // 3
        M {
            name: "BIsFeatureBlocked",
            flat: "BIsFeatureBlocked",
            msvc: 4,
            sig: "i",
            ret: 'b',
        }, // 4
        M {
            name: "BIsFeatureInBlockList",
            flat: "BIsFeatureInBlockList",
            msvc: 5,
            sig: "i",
            ret: 'b',
        }, // 5
    ],
};

pub static ISTEAMVIDEO: Iface = Iface {
    class: "ISteamVideo",
    version: "STEAMVIDEO_INTERFACE_V002",
    methods: &[
        M {
            name: "GetVideoURL",
            flat: "GetVideoURL",
            msvc: 0,
            sig: "i",
            ret: 'v',
        }, // 0
        M {
            name: "IsBroadcasting",
            flat: "IsBroadcasting",
            msvc: 1,
            sig: "p",
            ret: 'b',
        }, // 1
        M {
            name: "GetOPFSettings",
            flat: "GetOPFSettings",
            msvc: 2,
            sig: "i",
            ret: 'v',
        }, // 2
        M {
            name: "GetOPFStringForApp",
            flat: "GetOPFStringForApp",
            msvc: 3,
            sig: "ipp",
            ret: 'b',
        }, // 3
    ],
};

pub static ISTEAMAPPLIST: Iface = Iface {
    class: "ISteamAppList",
    version: "STEAMAPPLIST_INTERFACE_VERSION001",
    methods: &[
        M {
            name: "GetNumInstalledApps",
            flat: "GetNumInstalledApps",
            msvc: 0,
            sig: "",
            ret: 'i',
        }, // 0
        M {
            name: "GetInstalledApps",
            flat: "GetInstalledApps",
            msvc: 1,
            sig: "pi",
            ret: 'i',
        }, // 1
        M {
            name: "GetAppName",
            flat: "GetAppName",
            msvc: 2,
            sig: "ipi",
            ret: 'i',
        }, // 2
        M {
            name: "GetAppInstallDir",
            flat: "GetAppInstallDir",
            msvc: 3,
            sig: "ipi",
            ret: 'i',
        }, // 3
        M {
            name: "GetAppBuildId",
            flat: "GetAppBuildId",
            msvc: 4,
            sig: "i",
            ret: 'i',
        }, // 4
    ],
};

pub static ISTEAMNETWORKING: Iface = Iface {
    class: "ISteamNetworking",
    version: "SteamNetworking006",
    methods: &[
        M {
            name: "SendP2PPacket",
            flat: "SendP2PPacket",
            msvc: 0,
            sig: "lpiii",
            ret: 'b',
        }, // 0
        M {
            name: "IsP2PPacketAvailable",
            flat: "IsP2PPacketAvailable",
            msvc: 1,
            sig: "pi",
            ret: 'b',
        }, // 1
        M {
            name: "ReadP2PPacket",
            flat: "ReadP2PPacket",
            msvc: 2,
            sig: "pippi",
            ret: 'b',
        }, // 2
        M {
            name: "AcceptP2PSessionWithUser",
            flat: "AcceptP2PSessionWithUser",
            msvc: 3,
            sig: "l",
            ret: 'b',
        }, // 3
        M {
            name: "CloseP2PSessionWithUser",
            flat: "CloseP2PSessionWithUser",
            msvc: 4,
            sig: "l",
            ret: 'b',
        }, // 4
        M {
            name: "CloseP2PChannelWithUser",
            flat: "CloseP2PChannelWithUser",
            msvc: 5,
            sig: "li",
            ret: 'b',
        }, // 5
        M {
            name: "GetP2PSessionState",
            flat: "GetP2PSessionState",
            msvc: 6,
            sig: "lp",
            ret: 'b',
        }, // 6
        M {
            name: "AllowP2PPacketRelay",
            flat: "AllowP2PPacketRelay",
            msvc: 7,
            sig: "b",
            ret: 'b',
        }, // 7
        M {
            name: "CreateListenSocket",
            flat: "CreateListenSocket",
            msvc: 8,
            sig: "iiib",
            ret: 'l',
        }, // 8
        M {
            name: "CreateP2PConnectionSocket",
            flat: "CreateP2PConnectionSocket",
            msvc: 9,
            sig: "liib",
            ret: 'l',
        }, // 9
        M {
            name: "CreateConnectionSocket",
            flat: "CreateConnectionSocket",
            msvc: 10,
            sig: "iii",
            ret: 'l',
        }, // 10
        M {
            name: "DestroySocket",
            flat: "DestroySocket",
            msvc: 11,
            sig: "lb",
            ret: 'b',
        }, // 11
        M {
            name: "DestroyListenSocket",
            flat: "DestroyListenSocket",
            msvc: 12,
            sig: "lb",
            ret: 'b',
        }, // 12
        M {
            name: "SendDataOnSocket",
            flat: "SendDataOnSocket",
            msvc: 13,
            sig: "lpib",
            ret: 'b',
        }, // 13
        M {
            name: "IsDataAvailableOnSocket",
            flat: "IsDataAvailableOnSocket",
            msvc: 14,
            sig: "lp",
            ret: 'b',
        }, // 14
        M {
            name: "RetrieveDataFromSocket",
            flat: "RetrieveDataFromSocket",
            msvc: 15,
            sig: "lpip",
            ret: 'b',
        }, // 15
        M {
            name: "IsDataAvailable",
            flat: "IsDataAvailable",
            msvc: 16,
            sig: "lpp",
            ret: 'b',
        }, // 16
        M {
            name: "RetrieveData",
            flat: "RetrieveData",
            msvc: 17,
            sig: "lpipp",
            ret: 'b',
        }, // 17
        M {
            name: "GetSocketInfo",
            flat: "GetSocketInfo",
            msvc: 18,
            sig: "lpppp",
            ret: 'b',
        }, // 18
        M {
            name: "GetListenSocketInfo",
            flat: "GetListenSocketInfo",
            msvc: 19,
            sig: "lpp",
            ret: 'b',
        }, // 19
        M {
            name: "GetSocketConnectionType",
            flat: "GetSocketConnectionType",
            msvc: 20,
            sig: "l",
            ret: 'i',
        }, // 20
        M {
            name: "GetMaxPacketSize",
            flat: "GetMaxPacketSize",
            msvc: 21,
            sig: "l",
            ret: 'i',
        }, // 21
    ],
};

pub static ISTEAMMATCHMAKING: Iface = Iface {
    class: "ISteamMatchmaking",
    version: "SteamMatchMaking009",
    methods: &[
        M {
            name: "GetFavoriteGameCount",
            flat: "GetFavoriteGameCount",
            msvc: 0,
            sig: "",
            ret: 'i',
        }, // 0
        M {
            name: "GetFavoriteGame",
            flat: "GetFavoriteGame",
            msvc: 1,
            sig: "ipppppp",
            ret: 'b',
        }, // 1
        M {
            name: "AddFavoriteGame",
            flat: "AddFavoriteGame",
            msvc: 2,
            sig: "iiiiii",
            ret: 'i',
        }, // 2
        M {
            name: "RemoveFavoriteGame",
            flat: "RemoveFavoriteGame",
            msvc: 3,
            sig: "iiiii",
            ret: 'b',
        }, // 3
        M {
            name: "RequestLobbyList",
            flat: "RequestLobbyList",
            msvc: 4,
            sig: "",
            ret: 'l',
        }, // 4
        M {
            name: "AddRequestLobbyListStringFilter",
            flat: "AddRequestLobbyListStringFilter",
            msvc: 5,
            sig: "ppi",
            ret: 'v',
        }, // 5
        M {
            name: "AddRequestLobbyListNumericalFilter",
            flat: "AddRequestLobbyListNumericalFilter",
            msvc: 6,
            sig: "pii",
            ret: 'v',
        }, // 6
        M {
            name: "AddRequestLobbyListNearValueFilter",
            flat: "AddRequestLobbyListNearValueFilter",
            msvc: 7,
            sig: "pi",
            ret: 'v',
        }, // 7
        M {
            name: "AddRequestLobbyListFilterSlotsAvailable",
            flat: "AddRequestLobbyListFilterSlotsAvailable",
            msvc: 8,
            sig: "i",
            ret: 'v',
        }, // 8
        M {
            name: "AddRequestLobbyListDistanceFilter",
            flat: "AddRequestLobbyListDistanceFilter",
            msvc: 9,
            sig: "i",
            ret: 'v',
        }, // 9
        M {
            name: "AddRequestLobbyListResultCountFilter",
            flat: "AddRequestLobbyListResultCountFilter",
            msvc: 10,
            sig: "i",
            ret: 'v',
        }, // 10
        M {
            name: "AddRequestLobbyListCompatibleMembersFilter",
            flat: "AddRequestLobbyListCompatibleMembersFilter",
            msvc: 11,
            sig: "l",
            ret: 'v',
        }, // 11
        M {
            name: "GetLobbyByIndex",
            flat: "GetLobbyByIndex",
            msvc: 12,
            sig: "i",
            ret: 'S',
        }, // 12
        M {
            name: "CreateLobby",
            flat: "CreateLobby",
            msvc: 13,
            sig: "ii",
            ret: 'l',
        }, // 13
        M {
            name: "JoinLobby",
            flat: "JoinLobby",
            msvc: 14,
            sig: "l",
            ret: 'l',
        }, // 14
        M {
            name: "LeaveLobby",
            flat: "LeaveLobby",
            msvc: 15,
            sig: "l",
            ret: 'v',
        }, // 15
        M {
            name: "InviteUserToLobby",
            flat: "InviteUserToLobby",
            msvc: 16,
            sig: "ll",
            ret: 'b',
        }, // 16
        M {
            name: "GetNumLobbyMembers",
            flat: "GetNumLobbyMembers",
            msvc: 17,
            sig: "l",
            ret: 'i',
        }, // 17
        M {
            name: "GetLobbyMemberByIndex",
            flat: "GetLobbyMemberByIndex",
            msvc: 18,
            sig: "li",
            ret: 'S',
        }, // 18
        M {
            name: "GetLobbyData",
            flat: "GetLobbyData",
            msvc: 19,
            sig: "lp",
            ret: 'c',
        }, // 19
        M {
            name: "SetLobbyData",
            flat: "SetLobbyData",
            msvc: 20,
            sig: "lpp",
            ret: 'b',
        }, // 20
        M {
            name: "GetLobbyDataCount",
            flat: "GetLobbyDataCount",
            msvc: 21,
            sig: "l",
            ret: 'i',
        }, // 21
        M {
            name: "GetLobbyDataByIndex",
            flat: "GetLobbyDataByIndex",
            msvc: 22,
            sig: "lipipi",
            ret: 'b',
        }, // 22
        M {
            name: "DeleteLobbyData",
            flat: "DeleteLobbyData",
            msvc: 23,
            sig: "lp",
            ret: 'b',
        }, // 23
        M {
            name: "GetLobbyMemberData",
            flat: "GetLobbyMemberData",
            msvc: 24,
            sig: "llp",
            ret: 'c',
        }, // 24
        M {
            name: "SetLobbyMemberData",
            flat: "SetLobbyMemberData",
            msvc: 25,
            sig: "lpp",
            ret: 'v',
        }, // 25
        M {
            name: "SendLobbyChatMsg",
            flat: "SendLobbyChatMsg",
            msvc: 26,
            sig: "lpi",
            ret: 'b',
        }, // 26
        M {
            name: "GetLobbyChatEntry",
            flat: "GetLobbyChatEntry",
            msvc: 27,
            sig: "lippip",
            ret: 'i',
        }, // 27
        M {
            name: "RequestLobbyData",
            flat: "RequestLobbyData",
            msvc: 28,
            sig: "l",
            ret: 'b',
        }, // 28
        M {
            name: "SetLobbyGameServer",
            flat: "SetLobbyGameServer",
            msvc: 29,
            sig: "liil",
            ret: 'v',
        }, // 29
        M {
            name: "GetLobbyGameServer",
            flat: "GetLobbyGameServer",
            msvc: 30,
            sig: "lppp",
            ret: 'b',
        }, // 30
        M {
            name: "SetLobbyMemberLimit",
            flat: "SetLobbyMemberLimit",
            msvc: 31,
            sig: "li",
            ret: 'b',
        }, // 31
        M {
            name: "GetLobbyMemberLimit",
            flat: "GetLobbyMemberLimit",
            msvc: 32,
            sig: "l",
            ret: 'i',
        }, // 32
        M {
            name: "SetLobbyType",
            flat: "SetLobbyType",
            msvc: 33,
            sig: "li",
            ret: 'b',
        }, // 33
        M {
            name: "SetLobbyJoinable",
            flat: "SetLobbyJoinable",
            msvc: 34,
            sig: "lb",
            ret: 'b',
        }, // 34
        M {
            name: "GetLobbyOwner",
            flat: "GetLobbyOwner",
            msvc: 35,
            sig: "l",
            ret: 'S',
        }, // 35
        M {
            name: "SetLobbyOwner",
            flat: "SetLobbyOwner",
            msvc: 36,
            sig: "ll",
            ret: 'b',
        }, // 36
        M {
            name: "SetLinkedLobby",
            flat: "SetLinkedLobby",
            msvc: 37,
            sig: "ll",
            ret: 'b',
        }, // 37
    ],
};

pub static ISTEAMMATCHMAKINGSERVERS: Iface = Iface {
    class: "ISteamMatchmakingServers",
    version: "SteamMatchMakingServers002",
    methods: &[
        M {
            name: "RequestInternetServerList",
            flat: "RequestInternetServerList",
            msvc: 0,
            sig: "ipip",
            ret: 'l',
        }, // 0
        M {
            name: "RequestLANServerList",
            flat: "RequestLANServerList",
            msvc: 1,
            sig: "ip",
            ret: 'l',
        }, // 1
        M {
            name: "RequestFriendsServerList",
            flat: "RequestFriendsServerList",
            msvc: 2,
            sig: "ipip",
            ret: 'l',
        }, // 2
        M {
            name: "RequestFavoritesServerList",
            flat: "RequestFavoritesServerList",
            msvc: 3,
            sig: "ipip",
            ret: 'l',
        }, // 3
        M {
            name: "RequestHistoryServerList",
            flat: "RequestHistoryServerList",
            msvc: 4,
            sig: "ipip",
            ret: 'l',
        }, // 4
        M {
            name: "RequestSpectatorServerList",
            flat: "RequestSpectatorServerList",
            msvc: 5,
            sig: "ipip",
            ret: 'l',
        }, // 5
        M {
            name: "ReleaseRequest",
            flat: "ReleaseRequest",
            msvc: 6,
            sig: "l",
            ret: 'v',
        }, // 6
        M {
            name: "GetServerDetails",
            flat: "GetServerDetails",
            msvc: 7,
            sig: "li",
            ret: 'P',
        }, // 7
        M {
            name: "CancelQuery",
            flat: "CancelQuery",
            msvc: 8,
            sig: "l",
            ret: 'v',
        }, // 8
        M {
            name: "RefreshQuery",
            flat: "RefreshQuery",
            msvc: 9,
            sig: "l",
            ret: 'v',
        }, // 9
        M {
            name: "IsRefreshing",
            flat: "IsRefreshing",
            msvc: 10,
            sig: "l",
            ret: 'b',
        }, // 10
        M {
            name: "GetServerCount",
            flat: "GetServerCount",
            msvc: 11,
            sig: "l",
            ret: 'i',
        }, // 11
        M {
            name: "RefreshServer",
            flat: "RefreshServer",
            msvc: 12,
            sig: "li",
            ret: 'v',
        }, // 12
        M {
            name: "PingServer",
            flat: "PingServer",
            msvc: 13,
            sig: "iip",
            ret: 'l',
        }, // 13
        M {
            name: "PlayerDetails",
            flat: "PlayerDetails",
            msvc: 14,
            sig: "iip",
            ret: 'l',
        }, // 14
        M {
            name: "ServerRules",
            flat: "ServerRules",
            msvc: 15,
            sig: "iip",
            ret: 'l',
        }, // 15
        M {
            name: "CancelServerQuery",
            flat: "CancelServerQuery",
            msvc: 16,
            sig: "l",
            ret: 'v',
        }, // 16
    ],
};

pub static ISTEAMGAMESEARCH: Iface = Iface {
    class: "ISteamGameSearch",
    version: "SteamMatchGameSearch001",
    methods: &[
        M {
            name: "AddGameSearchParams",
            flat: "AddGameSearchParams",
            msvc: 0,
            sig: "pp",
            ret: 'i',
        }, // 0
        M {
            name: "SearchForGameWithLobby",
            flat: "SearchForGameWithLobby",
            msvc: 1,
            sig: "lii",
            ret: 'i',
        }, // 1
        M {
            name: "SearchForGameSolo",
            flat: "SearchForGameSolo",
            msvc: 2,
            sig: "ii",
            ret: 'i',
        }, // 2
        M {
            name: "AcceptGame",
            flat: "AcceptGame",
            msvc: 3,
            sig: "",
            ret: 'i',
        }, // 3
        M {
            name: "DeclineGame",
            flat: "DeclineGame",
            msvc: 4,
            sig: "",
            ret: 'i',
        }, // 4
        M {
            name: "RetrieveConnectionDetails",
            flat: "RetrieveConnectionDetails",
            msvc: 5,
            sig: "lpi",
            ret: 'i',
        }, // 5
        M {
            name: "EndGameSearch",
            flat: "EndGameSearch",
            msvc: 6,
            sig: "",
            ret: 'i',
        }, // 6
        M {
            name: "SetGameHostParams",
            flat: "SetGameHostParams",
            msvc: 7,
            sig: "pp",
            ret: 'i',
        }, // 7
        M {
            name: "SetConnectionDetails",
            flat: "SetConnectionDetails",
            msvc: 8,
            sig: "pi",
            ret: 'i',
        }, // 8
        M {
            name: "RequestPlayersForGame",
            flat: "RequestPlayersForGame",
            msvc: 9,
            sig: "iii",
            ret: 'i',
        }, // 9
        M {
            name: "HostConfirmGameStart",
            flat: "HostConfirmGameStart",
            msvc: 10,
            sig: "l",
            ret: 'i',
        }, // 10
        M {
            name: "CancelRequestPlayersForGame",
            flat: "CancelRequestPlayersForGame",
            msvc: 11,
            sig: "",
            ret: 'i',
        }, // 11
        M {
            name: "SubmitPlayerResult",
            flat: "SubmitPlayerResult",
            msvc: 12,
            sig: "lli",
            ret: 'i',
        }, // 12
        M {
            name: "EndGame",
            flat: "EndGame",
            msvc: 13,
            sig: "l",
            ret: 'i',
        }, // 13
    ],
};

pub static ISTEAMNETWORKINGSOCKETS: Iface = Iface {
    class: "ISteamNetworkingSockets",
    version: "SteamNetworkingSockets012",
    methods: &[
        M {
            name: "CreateListenSocketIP",
            flat: "CreateListenSocketIP",
            msvc: 0,
            sig: "pip",
            ret: 'l',
        }, // 0
        M {
            name: "ConnectByIPAddress",
            flat: "ConnectByIPAddress",
            msvc: 1,
            sig: "pip",
            ret: 'l',
        }, // 1
        M {
            name: "CreateListenSocketP2P",
            flat: "CreateListenSocketP2P",
            msvc: 2,
            sig: "iip",
            ret: 'l',
        }, // 2
        M {
            name: "ConnectP2P",
            flat: "ConnectP2P",
            msvc: 3,
            sig: "piip",
            ret: 'l',
        }, // 3
        M {
            name: "AcceptConnection",
            flat: "AcceptConnection",
            msvc: 4,
            sig: "l",
            ret: 'i',
        }, // 4
        M {
            name: "CloseConnection",
            flat: "CloseConnection",
            msvc: 5,
            sig: "lipb",
            ret: 'b',
        }, // 5
        M {
            name: "CloseListenSocket",
            flat: "CloseListenSocket",
            msvc: 6,
            sig: "l",
            ret: 'b',
        }, // 6
        M {
            name: "SetConnectionUserData",
            flat: "SetConnectionUserData",
            msvc: 7,
            sig: "ll",
            ret: 'b',
        }, // 7
        M {
            name: "GetConnectionUserData",
            flat: "GetConnectionUserData",
            msvc: 8,
            sig: "l",
            ret: 'l',
        }, // 8
        M {
            name: "SetConnectionName",
            flat: "SetConnectionName",
            msvc: 9,
            sig: "lp",
            ret: 'v',
        }, // 9
        M {
            name: "GetConnectionName",
            flat: "GetConnectionName",
            msvc: 10,
            sig: "lpi",
            ret: 'b',
        }, // 10
        M {
            name: "SendMessageToConnection",
            flat: "SendMessageToConnection",
            msvc: 11,
            sig: "lpiip",
            ret: 'i',
        }, // 11
        M {
            name: "SendMessages",
            flat: "SendMessages",
            msvc: 12,
            sig: "ipp",
            ret: 'v',
        }, // 12
        M {
            name: "FlushMessagesOnConnection",
            flat: "FlushMessagesOnConnection",
            msvc: 13,
            sig: "l",
            ret: 'i',
        }, // 13
        M {
            name: "ReceiveMessagesOnConnection",
            flat: "ReceiveMessagesOnConnection",
            msvc: 14,
            sig: "lpi",
            ret: 'i',
        }, // 14
        M {
            name: "GetConnectionInfo",
            flat: "GetConnectionInfo",
            msvc: 15,
            sig: "lp",
            ret: 'b',
        }, // 15
        M {
            name: "GetConnectionRealTimeStatus",
            flat: "GetConnectionRealTimeStatus",
            msvc: 16,
            sig: "lpip",
            ret: 'i',
        }, // 16
        M {
            name: "GetDetailedConnectionStatus",
            flat: "GetDetailedConnectionStatus",
            msvc: 17,
            sig: "lpi",
            ret: 'i',
        }, // 17
        M {
            name: "GetListenSocketAddress",
            flat: "GetListenSocketAddress",
            msvc: 18,
            sig: "lp",
            ret: 'b',
        }, // 18
        M {
            name: "CreateSocketPair",
            flat: "CreateSocketPair",
            msvc: 19,
            sig: "ppbpp",
            ret: 'b',
        }, // 19
        M {
            name: "ConfigureConnectionLanes",
            flat: "ConfigureConnectionLanes",
            msvc: 20,
            sig: "lipp",
            ret: 'i',
        }, // 20
        M {
            name: "GetIdentity",
            flat: "GetIdentity",
            msvc: 21,
            sig: "p",
            ret: 'b',
        }, // 21
        M {
            name: "InitAuthentication",
            flat: "InitAuthentication",
            msvc: 22,
            sig: "",
            ret: 'i',
        }, // 22
        M {
            name: "GetAuthenticationStatus",
            flat: "GetAuthenticationStatus",
            msvc: 23,
            sig: "p",
            ret: 'i',
        }, // 23
        M {
            name: "CreatePollGroup",
            flat: "CreatePollGroup",
            msvc: 24,
            sig: "",
            ret: 'l',
        }, // 24
        M {
            name: "DestroyPollGroup",
            flat: "DestroyPollGroup",
            msvc: 25,
            sig: "l",
            ret: 'b',
        }, // 25
        M {
            name: "SetConnectionPollGroup",
            flat: "SetConnectionPollGroup",
            msvc: 26,
            sig: "ll",
            ret: 'b',
        }, // 26
        M {
            name: "ReceiveMessagesOnPollGroup",
            flat: "ReceiveMessagesOnPollGroup",
            msvc: 27,
            sig: "lpi",
            ret: 'i',
        }, // 27
        M {
            name: "ReceivedRelayAuthTicket",
            flat: "ReceivedRelayAuthTicket",
            msvc: 28,
            sig: "pip",
            ret: 'b',
        }, // 28
        M {
            name: "FindRelayAuthTicketForServer",
            flat: "FindRelayAuthTicketForServer",
            msvc: 29,
            sig: "pip",
            ret: 'i',
        }, // 29
        M {
            name: "ConnectToHostedDedicatedServer",
            flat: "ConnectToHostedDedicatedServer",
            msvc: 30,
            sig: "piip",
            ret: 'l',
        }, // 30
        M {
            name: "GetHostedDedicatedServerPort",
            flat: "GetHostedDedicatedServerPort",
            msvc: 31,
            sig: "",
            ret: 'i',
        }, // 31
        M {
            name: "GetHostedDedicatedServerPOPID",
            flat: "GetHostedDedicatedServerPOPID",
            msvc: 32,
            sig: "",
            ret: 'l',
        }, // 32
        M {
            name: "GetHostedDedicatedServerAddress",
            flat: "GetHostedDedicatedServerAddress",
            msvc: 33,
            sig: "p",
            ret: 'i',
        }, // 33
        M {
            name: "CreateHostedDedicatedServerListenSocket",
            flat: "CreateHostedDedicatedServerListenSocket",
            msvc: 34,
            sig: "iip",
            ret: 'l',
        }, // 34
        M {
            name: "GetGameCoordinatorServerLogin",
            flat: "GetGameCoordinatorServerLogin",
            msvc: 35,
            sig: "ppp",
            ret: 'i',
        }, // 35
        M {
            name: "ConnectP2PCustomSignaling",
            flat: "ConnectP2PCustomSignaling",
            msvc: 36,
            sig: "ppiip",
            ret: 'l',
        }, // 36
        M {
            name: "ReceivedP2PCustomSignal",
            flat: "ReceivedP2PCustomSignal",
            msvc: 37,
            sig: "pip",
            ret: 'b',
        }, // 37
        M {
            name: "GetCertificateRequest",
            flat: "GetCertificateRequest",
            msvc: 38,
            sig: "ppp",
            ret: 'b',
        }, // 38
        M {
            name: "SetCertificate",
            flat: "SetCertificate",
            msvc: 39,
            sig: "pip",
            ret: 'b',
        }, // 39
        M {
            name: "ResetIdentity",
            flat: "ResetIdentity",
            msvc: 40,
            sig: "p",
            ret: 'v',
        }, // 40
        M {
            name: "RunCallbacks",
            flat: "RunCallbacks",
            msvc: 41,
            sig: "",
            ret: 'v',
        }, // 41
        M {
            name: "BeginAsyncRequestFakeIP",
            flat: "BeginAsyncRequestFakeIP",
            msvc: 42,
            sig: "i",
            ret: 'b',
        }, // 42
        M {
            name: "GetFakeIP",
            flat: "GetFakeIP",
            msvc: 43,
            sig: "ip",
            ret: 'v',
        }, // 43
        M {
            name: "CreateListenSocketP2PFakeIP",
            flat: "CreateListenSocketP2PFakeIP",
            msvc: 44,
            sig: "iip",
            ret: 'l',
        }, // 44
        M {
            name: "GetRemoteFakeIPForConnection",
            flat: "GetRemoteFakeIPForConnection",
            msvc: 45,
            sig: "lp",
            ret: 'i',
        }, // 45
        M {
            name: "CreateFakeUDPPort",
            flat: "CreateFakeUDPPort",
            msvc: 46,
            sig: "i",
            ret: 'P',
        }, // 46
    ],
};

pub static ISTEAMNETWORKINGUTILS: Iface = Iface {
    class: "ISteamNetworkingUtils",
    version: "SteamNetworkingUtils004",
    methods: &[
        M {
            name: "AllocateMessage",
            flat: "AllocateMessage",
            msvc: 0,
            sig: "i",
            ret: 'P',
        }, // 0
        M {
            name: "GetRelayNetworkStatus",
            flat: "GetRelayNetworkStatus",
            msvc: 1,
            sig: "p",
            ret: 'i',
        }, // 1
        M {
            name: "GetLocalPingLocation",
            flat: "GetLocalPingLocation",
            msvc: 2,
            sig: "p",
            ret: 'f',
        }, // 2
        M {
            name: "EstimatePingTimeBetweenTwoLocations",
            flat: "EstimatePingTimeBetweenTwoLocations",
            msvc: 3,
            sig: "pp",
            ret: 'i',
        }, // 3
        M {
            name: "EstimatePingTimeFromLocalHost",
            flat: "EstimatePingTimeFromLocalHost",
            msvc: 4,
            sig: "p",
            ret: 'i',
        }, // 4
        M {
            name: "ConvertPingLocationToString",
            flat: "ConvertPingLocationToString",
            msvc: 5,
            sig: "ppi",
            ret: 'v',
        }, // 5
        M {
            name: "ParsePingLocationString",
            flat: "ParsePingLocationString",
            msvc: 6,
            sig: "pp",
            ret: 'b',
        }, // 6
        M {
            name: "CheckPingDataUpToDate",
            flat: "CheckPingDataUpToDate",
            msvc: 7,
            sig: "f",
            ret: 'b',
        }, // 7
        M {
            name: "GetPingToDataCenter",
            flat: "GetPingToDataCenter",
            msvc: 8,
            sig: "lp",
            ret: 'i',
        }, // 8
        M {
            name: "GetDirectPingToPOP",
            flat: "GetDirectPingToPOP",
            msvc: 9,
            sig: "l",
            ret: 'i',
        }, // 9
        M {
            name: "GetPOPCount",
            flat: "GetPOPCount",
            msvc: 10,
            sig: "",
            ret: 'i',
        }, // 10
        M {
            name: "GetPOPList",
            flat: "GetPOPList",
            msvc: 11,
            sig: "pi",
            ret: 'i',
        }, // 11
        M {
            name: "GetLocalTimestamp",
            flat: "GetLocalTimestamp",
            msvc: 12,
            sig: "",
            ret: 'l',
        }, // 12
        M {
            name: "SetDebugOutputFunction",
            flat: "SetDebugOutputFunction",
            msvc: 13,
            sig: "iH",
            ret: 'v',
        }, // 13
        M {
            name: "GetIPv4FakeIPType",
            flat: "GetIPv4FakeIPType",
            msvc: 14,
            sig: "i",
            ret: 'i',
        }, // 14
        M {
            name: "GetRealIdentityForFakeIP",
            flat: "GetRealIdentityForFakeIP",
            msvc: 15,
            sig: "pp",
            ret: 'i',
        }, // 15
        M {
            name: "SetConfigValue",
            flat: "SetConfigValue",
            msvc: 16,
            sig: "iilip",
            ret: 'b',
        }, // 16
        M {
            name: "GetConfigValue",
            flat: "GetConfigValue",
            msvc: 17,
            sig: "iilppp",
            ret: 'i',
        }, // 17
        M {
            name: "GetConfigValueInfo",
            flat: "GetConfigValueInfo",
            msvc: 18,
            sig: "ipp",
            ret: 'c',
        }, // 18
        M {
            name: "IterateGenericEditableConfigValues",
            flat: "IterateGenericEditableConfigValues",
            msvc: 19,
            sig: "ib",
            ret: 'i',
        }, // 19
        M {
            name: "SteamNetworkingIPAddr_ToString",
            flat: "SteamNetworkingIPAddr_ToString",
            msvc: 20,
            sig: "pplb",
            ret: 'v',
        }, // 20
        M {
            name: "SteamNetworkingIPAddr_ParseString",
            flat: "SteamNetworkingIPAddr_ParseString",
            msvc: 21,
            sig: "pp",
            ret: 'b',
        }, // 21
        M {
            name: "SteamNetworkingIPAddr_GetFakeIPType",
            flat: "SteamNetworkingIPAddr_GetFakeIPType",
            msvc: 22,
            sig: "p",
            ret: 'i',
        }, // 22
        M {
            name: "SteamNetworkingIdentity_ToString",
            flat: "SteamNetworkingIdentity_ToString",
            msvc: 23,
            sig: "ppl",
            ret: 'v',
        }, // 23
        M {
            name: "SteamNetworkingIdentity_ParseString",
            flat: "SteamNetworkingIdentity_ParseString",
            msvc: 24,
            sig: "pp",
            ret: 'b',
        }, // 24
    ],
};

pub static ISTEAMHTMLSURFACE: Iface = Iface {
    class: "ISteamHTMLSurface",
    version: "STEAMHTMLSURFACE_INTERFACE_VERSION_005",
    methods: &[
        M {
            name: "~ISteamHTMLSurface",
            flat: "~ISteamHTMLSurface",
            msvc: 0,
            sig: "",
            ret: 'x',
        }, // 0
        M {
            name: "~ISteamHTMLSurface (deleting)",
            flat: "~ISteamHTMLSurface",
            msvc: 0,
            sig: "",
            ret: 'x',
        }, // 1
        M {
            name: "Init",
            flat: "Init",
            msvc: 1,
            sig: "",
            ret: 'b',
        }, // 2
        M {
            name: "Shutdown",
            flat: "Shutdown",
            msvc: 2,
            sig: "",
            ret: 'b',
        }, // 3
        M {
            name: "CreateBrowser",
            flat: "CreateBrowser",
            msvc: 3,
            sig: "pp",
            ret: 'l',
        }, // 4
        M {
            name: "RemoveBrowser",
            flat: "RemoveBrowser",
            msvc: 4,
            sig: "l",
            ret: 'v',
        }, // 5
        M {
            name: "LoadURL",
            flat: "LoadURL",
            msvc: 5,
            sig: "lpp",
            ret: 'v',
        }, // 6
        M {
            name: "SetSize",
            flat: "SetSize",
            msvc: 6,
            sig: "lii",
            ret: 'v',
        }, // 7
        M {
            name: "StopLoad",
            flat: "StopLoad",
            msvc: 7,
            sig: "l",
            ret: 'v',
        }, // 8
        M {
            name: "Reload",
            flat: "Reload",
            msvc: 8,
            sig: "l",
            ret: 'v',
        }, // 9
        M {
            name: "GoBack",
            flat: "GoBack",
            msvc: 9,
            sig: "l",
            ret: 'v',
        }, // 10
        M {
            name: "GoForward",
            flat: "GoForward",
            msvc: 10,
            sig: "l",
            ret: 'v',
        }, // 11
        M {
            name: "AddHeader",
            flat: "AddHeader",
            msvc: 11,
            sig: "lpp",
            ret: 'v',
        }, // 12
        M {
            name: "ExecuteJavascript",
            flat: "ExecuteJavascript",
            msvc: 12,
            sig: "lp",
            ret: 'v',
        }, // 13
        M {
            name: "MouseUp",
            flat: "MouseUp",
            msvc: 13,
            sig: "li",
            ret: 'v',
        }, // 14
        M {
            name: "MouseDown",
            flat: "MouseDown",
            msvc: 14,
            sig: "li",
            ret: 'v',
        }, // 15
        M {
            name: "MouseDoubleClick",
            flat: "MouseDoubleClick",
            msvc: 15,
            sig: "li",
            ret: 'v',
        }, // 16
        M {
            name: "MouseMove",
            flat: "MouseMove",
            msvc: 16,
            sig: "lii",
            ret: 'v',
        }, // 17
        M {
            name: "MouseWheel",
            flat: "MouseWheel",
            msvc: 17,
            sig: "li",
            ret: 'v',
        }, // 18
        M {
            name: "KeyDown",
            flat: "KeyDown",
            msvc: 18,
            sig: "liib",
            ret: 'v',
        }, // 19
        M {
            name: "KeyUp",
            flat: "KeyUp",
            msvc: 19,
            sig: "lii",
            ret: 'v',
        }, // 20
        M {
            name: "KeyChar",
            flat: "KeyChar",
            msvc: 20,
            sig: "lii",
            ret: 'v',
        }, // 21
        M {
            name: "SetHorizontalScroll",
            flat: "SetHorizontalScroll",
            msvc: 21,
            sig: "li",
            ret: 'v',
        }, // 22
        M {
            name: "SetVerticalScroll",
            flat: "SetVerticalScroll",
            msvc: 22,
            sig: "li",
            ret: 'v',
        }, // 23
        M {
            name: "SetKeyFocus",
            flat: "SetKeyFocus",
            msvc: 23,
            sig: "lb",
            ret: 'v',
        }, // 24
        M {
            name: "ViewSource",
            flat: "ViewSource",
            msvc: 24,
            sig: "l",
            ret: 'v',
        }, // 25
        M {
            name: "CopyToClipboard",
            flat: "CopyToClipboard",
            msvc: 25,
            sig: "l",
            ret: 'v',
        }, // 26
        M {
            name: "PasteFromClipboard",
            flat: "PasteFromClipboard",
            msvc: 26,
            sig: "l",
            ret: 'v',
        }, // 27
        M {
            name: "Find",
            flat: "Find",
            msvc: 27,
            sig: "lpbb",
            ret: 'v',
        }, // 28
        M {
            name: "StopFind",
            flat: "StopFind",
            msvc: 28,
            sig: "l",
            ret: 'v',
        }, // 29
        M {
            name: "GetLinkAtPosition",
            flat: "GetLinkAtPosition",
            msvc: 29,
            sig: "lii",
            ret: 'v',
        }, // 30
        M {
            name: "SetCookie",
            flat: "SetCookie",
            msvc: 30,
            sig: "ppppibb",
            ret: 'v',
        }, // 31
        M {
            name: "SetPageScaleFactor",
            flat: "SetPageScaleFactor",
            msvc: 31,
            sig: "lfii",
            ret: 'v',
        }, // 32
        M {
            name: "SetBackgroundMode",
            flat: "SetBackgroundMode",
            msvc: 32,
            sig: "lb",
            ret: 'v',
        }, // 33
        M {
            name: "SetDPIScalingFactor",
            flat: "SetDPIScalingFactor",
            msvc: 33,
            sig: "lf",
            ret: 'v',
        }, // 34
        M {
            name: "OpenDeveloperTools",
            flat: "OpenDeveloperTools",
            msvc: 34,
            sig: "l",
            ret: 'v',
        }, // 35
        M {
            name: "AllowStartRequest",
            flat: "AllowStartRequest",
            msvc: 35,
            sig: "lb",
            ret: 'v',
        }, // 36
        M {
            name: "JSDialogResponse",
            flat: "JSDialogResponse",
            msvc: 36,
            sig: "lb",
            ret: 'v',
        }, // 37
        M {
            name: "FileLoadDialogResponse",
            flat: "FileLoadDialogResponse",
            msvc: 37,
            sig: "lp",
            ret: 'v',
        }, // 38
    ],
};

pub static ALL: [&Iface; 25] = [
    &ISTEAMUSER,
    &ISTEAMUTILS,
    &ISTEAMFRIENDS,
    &ISTEAMAPPS,
    &ISTEAMUSERSTATS,
    &ISTEAMREMOTESTORAGE,
    &ISTEAMCLIENT,
    &ISTEAMUGC,
    &ISTEAMINPUT,
    &ISTEAMCONTROLLER,
    &ISTEAMHTTP,
    &ISTEAMINVENTORY,
    &ISTEAMMUSIC,
    &ISTEAMMUSICREMOTE,
    &ISTEAMSCREENSHOTS,
    &ISTEAMPARENTALSETTINGS,
    &ISTEAMVIDEO,
    &ISTEAMAPPLIST,
    &ISTEAMNETWORKING,
    &ISTEAMMATCHMAKING,
    &ISTEAMMATCHMAKINGSERVERS,
    &ISTEAMGAMESEARCH,
    &ISTEAMNETWORKINGSOCKETS,
    &ISTEAMNETWORKINGUTILS,
    &ISTEAMHTMLSURFACE,
];
