import * as fs from 'fs';

class TemplateContext {
  private templateFile: string;
  constructor(fileInput: string) {
    this.templateFile = fileInput;
  }
  renderContent(): string {
    return fs.readFileSync(this.templateFile, 'utf8');
  }
}

export function handleRender(req: any): string {
  const ctx = new TemplateContext(req.query.template);
  return ctx.renderContent();
}
