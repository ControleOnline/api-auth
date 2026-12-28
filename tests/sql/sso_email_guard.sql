INSERT INTO sso_identity (email) VALUES ('ana@x.com');

INSERT INTO sso_identity (email) VALUES ('Ana@X.com');

INSERT INTO sso_identity (email) VALUES ('ana@x.com');

INSERT INTO sso_identity (email) VALUES ('joao');

INSERT INTO sso_identity (email) VALUES ('a b@x.com');

INSERT INTO sso_identity (email) VALUES (' ana2@x.com');

INSERT INTO sso_identity (email) VALUES ('a..b@x.com');

INSERT INTO sso_identity (email) VALUES ('a@x');

INSERT INTO sso_identity (email) VALUES (NULL);

INSERT INTO sso_identity (email) VALUES ('joao.3@usuarios.controleonline.com');

UPDATE sso_identity SET email = 'ANA@x.com' WHERE email = 'ana@x.com';

UPDATE sso_identity SET email = 'ok.new@x.com' WHERE email = 'ana@x.com';

INSERT INTO auth.users (email) VALUES ('bad login');

INSERT INTO auth.users (email) VALUES (NULL);

INSERT INTO auth.users (email) VALUES ('good@x.com');

UPDATE auth.users SET email = 'Bad@x.com';

UPDATE auth.users SET phone = '1' ;

SELECT email FROM sso_identity ORDER BY email;

SELECT email FROM auth.users;

