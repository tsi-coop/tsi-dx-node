package org.tsicoop.dxnode.framework;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class PayloadStoreTest {

    @TempDir Path storage;

    @Test
    void twoTransfersWithTheSameFileName_keepTheirOwnContent() throws Exception {
        UUID a = UUID.randomUUID(), b = UUID.randomUUID();
        Files.writeString(PayloadStore.create(storage.toString(), a, "report.json"), "for A");
        Files.writeString(PayloadStore.create(storage.toString(), b, "report.json"), "for B");
        assertEquals("for A", Files.readString(PayloadStore.locate(storage.toString(), a, "report.json")));
        assertEquals("for B", Files.readString(PayloadStore.locate(storage.toString(), b, "report.json")));
    }

    @Test
    void aTransferStoredByAnEarlierRelease_isStillFound() throws Exception {
        Files.writeString(storage.resolve("old.json"), "old");
        assertEquals("old", Files.readString(PayloadStore.locate(storage.toString(), UUID.randomUUID(), "old.json")));
    }

    @Test
    void aPurgedTransfer_neverPicksUpAnOlderFileOfTheSameName() throws Exception {
        Files.writeString(storage.resolve("report.json"), "old");
        UUID t = UUID.randomUUID();
        Path p = PayloadStore.create(storage.toString(), t, "report.json");
        Files.writeString(p, "new");
        Files.delete(p);
        assertFalse(Files.exists(PayloadStore.locate(storage.toString(), t, "report.json")));
    }

    @Test
    void unsafeNamesAreRefused() {
        assertThrows(IllegalArgumentException.class, () -> PayloadStore.create(storage.toString(), UUID.randomUUID(), "../x"));
        assertThrows(IllegalArgumentException.class, () -> PayloadStore.locate(storage.toString(), UUID.randomUUID(), ".."));
    }
}
