package eu.osmosis.auth.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HexFormat;
import java.util.Optional;
import org.junit.jupiter.api.Test;

class SsoCookieTest {

    // Pinned cross-language interop vector. The same (key, user, exp) mints this exact string in
    // osmosis-auth (Java), server.py (Python) and vps-health (Go); if this breaks, single sign-on
    // breaks fleet-wide. Do not update the expected value to make a failure go away.
    private static final String KEY = "testkey123";
    private static final String USER = "osmosis";
    private static final long EXP = 9999999999L;
    private static final String REF =
            "b3Ntb3Npczo5OTk5OTk5OTk5OmEzYmQ1NTU0MWI0MTBkOWUzYWUzZWFhNjU3OTdmMGY2NGU2ZDE4MjhlNzcyOTkzZGU5ZWY0ZDkwOWM2MTI1ZTQ=";

    // The guest-account contract's vectors, shared with osmosis-auth, server.py and vps-health in the same way.
    private static final String CKEY = "test-signing-key-0123456789";
    private static final long CEXP = 4102444800L;
    private static final String K2_HEX = "3fa94106fbb9c67e7a02634c8c6cffc406a5341e2fb710f24facf8e2c8d4a53c";
    private static final String V1_OWNER =
            "b3duZXI6NDEwMjQ0NDgwMDo0N2RlODcxNDA1MmFlN2VmMzgxMWQ1M2YwMWQ1ZmRmMWMyNGE1ZDc0MThjZjBmYmEzYWFjMTMyNjg5NjFjNzNh";
    private static final String V2_ALICE =
            "YWxpY2U6NDEwMjQ0NDgwMDoyOGY1NWQxMWYwODFlNmIzMGMzM2M1YzUwNDZlMjQ3NmRhNmE2MGQ3MGMyMTY5NjEwNzljYzgwOTU2MTc2NjU1";
    private static final String V1_ON_ALICE =
            "YWxpY2U6NDEwMjQ0NDgwMDo1Zjk1MTU2YTY1YzEzNGZhNTUyMjdiZDk3NzUwMmIxZmM4MjljNTkyNDQ4YjhiNzJkMWM1MGZhMTQ3ODMyMjFm";
    private static final String V2_ON_OWNER =
            "b3duZXI6NDEwMjQ0NDgwMDowNzY0NzgwODRmMjdiM2IzZjE1MmM2YmVmZDM3ZTUwNWE0NWYzMmE5NDdhMGQ2NDFjYjY3Y2ZkMjFhYzhiZDI3";
    private static final long BEFORE = 1_800_000_000L;

    @Test
    void mintMatchesTheCrossLanguageVector() {
        assertEquals(REF, SsoCookie.mint(KEY, USER, EXP));
    }

    @Test
    @SuppressWarnings("deprecation")
    void validation() {
        assertTrue(SsoCookie.valid(KEY, REF, 0));
        assertFalse(SsoCookie.valid("wrongkey", REF, 0), "wrong key");
        assertFalse(SsoCookie.valid(KEY, REF, EXP), "expired (now == exp)");
        assertFalse(SsoCookie.valid(KEY, "not-base64!!", 0), "garbage");
        assertFalse(SsoCookie.valid(KEY, "", 0), "empty");
        assertTrue(SsoCookie.valid(KEY, SsoCookie.mint(KEY, USER, EXP), 0), "round-trip");
    }

    @Test
    void theContractVectorsAreMintedExactly() {
        assertEquals(K2_HEX, HexFormat.of().formatHex(SsoCookie.v2Key(CKEY)));
        assertEquals(V1_OWNER, SsoCookie.mint(CKEY, "osmosis", CEXP));
        assertEquals(V2_ALICE, SsoCookie.mintV2(CKEY, "alice", CEXP));
        assertEquals(V1_ON_ALICE, SsoCookie.mint(CKEY, "alice", CEXP));
        assertEquals(V2_ON_OWNER, SsoCookie.mintV2(CKEY, "osmosis", CEXP));
        // ...and match the tests' own, independent recipe.
        assertEquals(V1_OWNER, TestCookies.v1(CKEY, "osmosis", CEXP));
        assertEquals(V2_ALICE, TestCookies.v2(CKEY, "alice", CEXP));
    }

    @Test
    void theOwnersV1CookieIsTheOwner() {
        assertEquals(Optional.of(new SsoCookie.Identity("osmosis", true, CEXP)),
                SsoCookie.verify(CKEY, "osmosis", V1_OWNER, BEFORE));
        assertEquals(CEXP - 7_776_000L, SsoCookie.verify(CKEY, "osmosis", V1_OWNER, BEFORE).get().issuedAt());
    }

    @Test
    void aGuestsV2CookieIsThatGuestAndNotTheOwner() {
        assertEquals(Optional.of(new SsoCookie.Identity("alice", false, CEXP)),
                SsoCookie.verify(CKEY, "osmosis", V2_ALICE, BEFORE));
    }

    @Test
    void aV1SignatureOnAnyoneButTheOwnerIsRefused() {
        assertEquals(Optional.empty(), SsoCookie.verify(CKEY, "osmosis", V1_ON_ALICE, BEFORE));
    }

    @Test
    void aV2SignatureOnTheOwnersNameIsRefused() {
        assertEquals(Optional.empty(), SsoCookie.verify(CKEY, "osmosis", V2_ON_OWNER, BEFORE));
    }

    @Test
    void expiredWrongKeyAndGarbageAreRefused() {
        assertEquals(Optional.empty(), SsoCookie.verify(CKEY, "osmosis", V1_OWNER, CEXP), "now == exp");
        assertEquals(Optional.empty(), SsoCookie.verify(CKEY, "osmosis", V2_ALICE, CEXP + 1), "after exp");
        assertEquals(Optional.empty(), SsoCookie.verify("other-key", "osmosis", V1_OWNER, BEFORE));
        assertEquals(Optional.empty(), SsoCookie.verify("other-key", "osmosis", V2_ALICE, BEFORE));
        assertEquals(Optional.empty(), SsoCookie.verify("", "osmosis", V1_OWNER, BEFORE), "no key configured");
        assertEquals(Optional.empty(), SsoCookie.verify(CKEY, "", V2_ALICE, BEFORE), "no owner configured");
        assertEquals(Optional.empty(), SsoCookie.verify(CKEY, "osmosis", "not-base64!!", BEFORE));
        assertEquals(Optional.empty(), SsoCookie.verify(CKEY, "osmosis", "", BEFORE));
        assertEquals(Optional.empty(), SsoCookie.verify(CKEY, "osmosis", null, BEFORE));
        // the owner's name is configurable: with another owner, "osmosis" is just a guest name
        assertEquals(Optional.empty(), SsoCookie.verify(CKEY, "admin", V1_OWNER, BEFORE));
        assertEquals(Optional.of(new SsoCookie.Identity("osmosis", false, CEXP)),
                SsoCookie.verify(CKEY, "admin", V2_ON_OWNER, BEFORE));
    }

    @Test
    void aNameWithAColonSplitsOnTheLastTwo() {
        String c = SsoCookie.mintV2(CKEY, "a:b", CEXP);
        assertEquals(Optional.of(new SsoCookie.Identity("a:b", false, CEXP)), SsoCookie.verify(CKEY, "osmosis", c, BEFORE));
    }
}
