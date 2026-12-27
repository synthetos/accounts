import { adminFixture } from './roles-fixture.mjs';

export async function directory() {
  const f = await adminFixture();
  const user = f.db.prepare('INSERT INTO users(id,display_name,created_at) VALUES(?,?,?)');
  const identity = f.db.prepare("INSERT INTO identities(id,user_id,provider,provider_subject,login,linked_at) VALUES(?,?,'github',?,?,?)");
  const grant = f.db.prepare('INSERT INTO roles(user_id,role,granted_at) VALUES(?,?,?)');
  for (let i = 1; i < 500; i++) {
    const id = 'usr_' + String(i).padStart(26, '0');
    const login = 'person-' + String(i).padStart(3, '0');
    user.run(id, login, f.now);
    identity.run(login, id, String(900000 + i), login, f.now);
    if (i % 3) grant.run(id, i % 3 === 1 ? 'member' : 'tester', f.now);
  }
  return f;
}
