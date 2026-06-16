-- Migration: Drop and recreate SponsoredTips + TipsOfDay with simplified schema
-- Run this against hawkeye-DB-test

-- Drop in FK order
DROP TABLE IF EXISTS dbo.TipsOfDay;
DROP TABLE IF EXISTS dbo.SponsoredTips;

-- Simplified SponsoredTips: just colors, title, subtitle
CREATE TABLE dbo.SponsoredTips (
    ID           INT            NOT NULL PRIMARY KEY IDENTITY,
    Title        NVARCHAR(200)  NOT NULL,
    Subtitle     NVARCHAR(500)  NULL,
    BannerColor1 NVARCHAR(10)   NULL,
    BannerColor2 NVARCHAR(10)   NULL
);

-- TipsOfDay: exactly 3 slots
CREATE TABLE dbo.TipsOfDay (
    Slot   INT      NOT NULL PRIMARY KEY CHECK (Slot IN (1, 2, 3)),
    TipID  INT      NOT NULL,
    Set_At DATETIME NOT NULL DEFAULT GETDATE(),
    CONSTRAINT FK_TipsOfDay_Tip
        FOREIGN KEY (TipID) REFERENCES dbo.SponsoredTips(ID)
);

-- Seed SponsoredTips
INSERT INTO dbo.SponsoredTips (Title, Subtitle, BannerColor1, BannerColor2) VALUES
('Spot common college scams',         'Recognize phishing & fake job offers',      '5B4FE9', '8B5CF6'),
('Document digital harassment safely','Save evidence & report incidents',           '8B5CF6', 'FF7AC6'),
('Meeting someone new? Stay safe',    'Tips for online and in-person connections',  '7C3AED', 'C56BE0'),
('Protect your privacy online',       'Simple ways to secure your accounts',        '4F46E5', '7C3AED'),
('Think before you share',            'Learn safer social media habits',            '9333EA', 'EC4899'),
('Respond to online abuse',           'Resources for reporting harassment',         '6366F1', 'A855F7'),
('Avoid identity theft on campus',    'Keep personal and financial data safe',      '7C3AED', 'D946EF'),
('Recognize catfishing red flags',    'Warning signs to watch for online',          '6D28D9', 'F472B6'),
('Build healthier online habits',     'Manage screen time and digital wellbeing',   '5B4FE9', 'C084FC');

-- Seed TipsOfDay with first 3
INSERT INTO dbo.TipsOfDay (Slot, TipID) VALUES (1, 1), (2, 2), (3, 3);
