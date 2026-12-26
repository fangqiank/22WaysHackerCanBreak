// ⚠️ 教学演示用内存数据库 — 重启 dev server 即重置，绝不用于生产
export type User = {
  id: number;
  username: string;
  name: string;
  role: string;
  credits: number;
  bio: string;
  passwordHash: string;
  ssn: string;
  balance: number;
};

function makeData() {
  return {
    jwtSecret: 'demo-secret-do-not-use-in-prod',
    webhookSecret: 'whsec_demo_123',
    users: [
      { id: 1, username: 'alice', name: 'Alice', role: 'user', credits: 100, bio: '我喜欢猫', passwordHash: 'hf_9x2a1', ssn: '123-45-6789', balance: 100 },
      { id: 2, username: 'bob', name: 'Bob', role: 'user', credits: 50, bio: '我喜欢狗', passwordHash: 'kq_77b3c', ssn: '987-65-4321', balance: 80 },
      { id: 3, username: 'carol', name: 'Carol', role: 'admin', credits: 999, bio: '管理员', passwordHash: 'adm_01zz', ssn: '000-00-0001', balance: 500 },
    ] as User[],
    invoices: [
      { id: 1001, ownerId: 1, amount: 250, item: '机械键盘' },
      { id: 1002, ownerId: 2, amount: 99, item: '鼠标' },
      { id: 1003, ownerId: 2, amount: 1299, item: '显示器' },
    ],
    comments: [
      { id: 1, author: 'alice', text: '好文章！' },
      { id: 2, author: 'bob', text: '很有用，收藏了' },
    ],
    products: [
      { id: 'p1', name: '咖啡豆', price: 60 },
      { id: 'p2', name: '降噪耳机', price: 500 },
    ],
    otpByUser: { alice: '428193' } as Record<string, string>,
    uploads: [] as { name: string; content: string }[],
    nextCommentId: 3,
  };
}

export const db = makeData();

export function resetDb() {
  const fresh = makeData();
  Object.assign(db, fresh);
}
