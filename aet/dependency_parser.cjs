/* Parse only supplied source with the verified TypeScript compiler. No project config or resolution. */
"use strict";
const fs=require("node:fs");
const ts=require(process.argv[2]);
if(ts.version!=="5.8.3")throw new Error("Compiler version mismatch");
const data=JSON.parse(fs.readFileSync(0,"utf8"));
const result={};
for(const [path,source] of Object.entries(data)){
  const ast=ts.createSourceFile(path,source,ts.ScriptTarget.Latest,true);
  if(ast.parseDiagnostics.length){result[path]={imports:[],dynamic:true,error:true};continue;}
  const imports=[];let dynamic=false;
  const add=(node,kind)=>{
    if(node && ts.isStringLiteralLike(node)){
      const line=ast.getLineAndCharacterOfPosition(node.getStart(ast)).line+1;
      imports.push({specifier:node.text,line,kind});
    }else dynamic=true;
  };
  function visit(n){
    if(ts.isImportDeclaration(n)||ts.isExportDeclaration(n)){
      if(n.moduleSpecifier)add(n.moduleSpecifier,"static");
    }else if(ts.isImportEqualsDeclaration(n)&&ts.isExternalModuleReference(n.moduleReference)){
      add(n.moduleReference.expression,"require");
    }else if(ts.isCallExpression(n)&&(n.expression.kind===ts.SyntaxKind.ImportKeyword||
        (ts.isIdentifier(n.expression)&&n.expression.text==="require"))){
      add(n.arguments.length===1?n.arguments[0]:null,n.expression.kind===ts.SyntaxKind.ImportKeyword?"dynamic-literal":"require");
    }
    ts.forEachChild(n,visit);
  }
  visit(ast);
  result[path]={imports,dynamic,error:false};
}
process.stdout.write(JSON.stringify(result));
