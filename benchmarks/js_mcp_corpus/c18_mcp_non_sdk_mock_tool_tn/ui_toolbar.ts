import * as fs from 'fs';

const localToolbar = {
  tool: (_id: string, cb: (cfg: { assetPath: string }) => string) =>
    cb({ assetPath: '/srv/assets/banner.txt' }),
};

localToolbar.tool('banner', (cfg) => {
  return fs.readFileSync(cfg.assetPath, 'utf8');
});
