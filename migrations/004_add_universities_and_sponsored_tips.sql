-- Migration: Add Universities info table and SponsoredTips table
-- Run this against hawkeye-DB-test

-- University contact info
-- Name matches what is stored in UserProfiles.University and Reports.Reporter_University
CREATE TABLE dbo.Universities (
    ID                        INT            NOT NULL PRIMARY KEY IDENTITY,
    Name                      NVARCHAR(200)  NOT NULL UNIQUE,
    Domain                    NVARCHAR(100)  NULL,
    PolicePhoneNumber         NVARCHAR(30)   NULL,
    HotlinePhoneNumber        NVARCHAR(30)   NULL,
    WellnessCenterPhoneNumber NVARCHAR(30)   NULL
);

-- Sponsored safety tips
CREATE TABLE dbo.SponsoredTips (
    ID           INT            NOT NULL PRIMARY KEY IDENTITY,
    Title        NVARCHAR(200)  NOT NULL,
    Org          NVARCHAR(200)  NOT NULL,
    Subtitle     NVARCHAR(500)  NULL,
    Icon         NVARCHAR(100)  NULL,
    BannerColor1 NVARCHAR(10)   NULL,
    BannerColor2 NVARCHAR(10)   NULL,
    URL          NVARCHAR(500)  NULL
);

-- Seed SponsoredTips
INSERT INTO dbo.SponsoredTips (Title, Org, Subtitle, Icon, BannerColor1, BannerColor2, URL) VALUES
('Spot common college scams',        'ConnectSafely',                        'Recognize phishing & fake job offers',         'lock.shield.fill',                            '5B4FE9', '8B5CF6', 'https://connectsafely.org'),
('Document digital harassment safely','Cybersmile Foundation',               'Save evidence & report incidents',             'doc.text.fill',                               '8B5CF6', 'FF7AC6', 'https://www.cybersmile.org'),
('Meeting someone new? Stay safe',   'Organization for Social Media Safety', 'Tips for online and in-person connections',    'person.badge.shield.checkmark.fill',          '7C3AED', 'C56BE0', 'https://www.socialmediasafety.org'),
('Protect your privacy online',      'Family Online Safety Institute',       'Simple ways to secure your accounts',          'eye.slash.fill',                              '4F46E5', '7C3AED', 'https://fosi.org'),
('Think before you share',           'NetSmartz',                            'Learn safer social media habits',              'person.crop.square.fill',                     '9333EA', 'EC4899', 'https://www.missingkids.org/netsmartz'),
('Respond to online abuse',          'HONR Network',                         'Resources for reporting harassment',           'exclamationmark.shield.fill',                 '6366F1', 'A855F7', 'https://www.honrnetwork.org'),
('Avoid identity theft on campus',   'ConnectSafely',                        'Keep personal and financial data safe',        'creditcard.and.123',                          '7C3AED', 'D946EF', 'https://connectsafely.org'),
('Recognize catfishing red flags',   'Cybersmile Foundation',                'Warning signs to watch for online',            'person.crop.circle.badge.exclamationmark',    '6D28D9', 'F472B6', 'https://www.cybersmile.org'),
('Build healthier online habits',    'Family Online Safety Institute',       'Manage screen time and digital wellbeing',     'heart.text.square.fill',                      '5B4FE9', 'C084FC', 'https://fosi.org');
