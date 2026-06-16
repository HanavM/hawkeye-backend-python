-- Migration: Add URL back to SponsoredTips
-- Run this against hawkeye-DB-test

DROP TABLE IF EXISTS dbo.TipsOfDay;
DROP TABLE IF EXISTS dbo.SponsoredTips;

CREATE TABLE dbo.SponsoredTips (
    ID           INT            NOT NULL PRIMARY KEY IDENTITY,
    Title        NVARCHAR(200)  NOT NULL,
    Subtitle     NVARCHAR(500)  NULL,
    BannerColor1 NVARCHAR(10)   NULL,
    BannerColor2 NVARCHAR(10)   NULL,
    URL          NVARCHAR(500)  NULL
);

CREATE TABLE dbo.TipsOfDay (
    Slot   INT      NOT NULL PRIMARY KEY CHECK (Slot IN (1, 2, 3)),
    TipID  INT      NOT NULL,
    Set_At DATETIME NOT NULL DEFAULT GETDATE(),
    CONSTRAINT FK_TipsOfDay_Tip
        FOREIGN KEY (TipID) REFERENCES dbo.SponsoredTips(ID)
);

INSERT INTO dbo.SponsoredTips (Title, Subtitle, BannerColor1, BannerColor2, URL) VALUES
('Spot common college scams',         'Recognize phishing & fake job offers',      '5B4FE9', '8B5CF6', 'https://connectsafely.org'),
('Document digital harassment safely','Save evidence & report incidents',           '8B5CF6', 'FF7AC6', 'https://www.cybersmile.org'),
('Meeting someone new? Stay safe',    'Tips for online and in-person connections',  '7C3AED', 'C56BE0', 'https://www.socialmediasafety.org'),
('Protect your privacy online',       'Simple ways to secure your accounts',        '4F46E5', '7C3AED', 'https://fosi.org'),
('Think before you share',            'Learn safer social media habits',            '9333EA', 'EC4899', 'https://www.missingkids.org/netsmartz'),
('Respond to online abuse',           'Resources for reporting harassment',         '6366F1', 'A855F7', 'https://www.honrnetwork.org'),
('Avoid identity theft on campus',    'Keep personal and financial data safe',      '7C3AED', 'D946EF', 'https://connectsafely.org'),
('Recognize catfishing red flags',    'Warning signs to watch for online',          '6D28D9', 'F472B6', 'https://www.cybersmile.org'),
('Build healthier online habits',     'Manage screen time and digital wellbeing',   '5B4FE9', 'C084FC', 'https://fosi.org');

INSERT INTO dbo.TipsOfDay (Slot, TipID) VALUES (1, 1), (2, 2), (3, 3);
