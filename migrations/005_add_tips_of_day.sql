-- Migration: Add TipsOfDay table
-- Exactly 3 rows (slots 1, 2, 3) — UPSERT to change them
-- Run this against hawkeye-DB-test

CREATE TABLE dbo.TipsOfDay (
    Slot   INT      NOT NULL PRIMARY KEY CHECK (Slot IN (1, 2, 3)),
    TipID  INT      NOT NULL,
    Set_At DATETIME NOT NULL DEFAULT GETDATE(),
    CONSTRAINT FK_TipsOfDay_Tip
        FOREIGN KEY (TipID) REFERENCES dbo.SponsoredTips(ID)
);

-- Seed with the first 3 tips so the table is never empty
INSERT INTO dbo.TipsOfDay (Slot, TipID) VALUES (1, 1), (2, 2), (3, 3);
