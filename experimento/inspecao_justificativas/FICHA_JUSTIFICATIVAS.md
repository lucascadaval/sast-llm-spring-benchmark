# Ficha de inspeção das justificativas dos LLMs

Gerada por `experimento/scripts/gerar_ficha_justificativas.py` (semente 20261123); não editar o código aqui. Análise posterior ao protocolo.

**O que é cada item.** Um achado sorteado das respostas válidas da condição L (40 itens, 10 por modelo, dos dois conjuntos). O código é exatamente o que o modelo recebeu: comentários removidos e, no OWASP Benchmark, nomes neutralizados; cada linha começa pelo seu número. O achado traz a CWE, a linha e a justificativa escritas pelo modelo, em inglês.

**Como preencher.** Marque com `x` uma opção por pergunta, trocando `[ ]` por `[x]`, e use o campo de observações quando marcar "sim" na pergunta 1, "não" na 2 ou "incorreta"/"parcialmente correta" na 3. Julgue apenas o que está no arquivo mostrado: o modelo não recebeu outros arquivos.

**Não abra `chave_amostra.csv` antes de terminar.** Ela diz qual modelo respondeu e se o achado contou como acerto, o que influenciaria a inspeção.

**Ao terminar:** `python3 -I scripts/apurar_ficha_justificativas.py` (a partir de `experimento/`).


## Item 01

### Código recebido pelo modelo

```java
1: 
2: 
3: 
4: 
5: 
6: 
7: 
8: 
9: 
10: 
11: 
12: 
13: 
14: 
15: 
16: 
17: 
18: package com.example.web;
19: 
20: import java.io.IOException;
21: import javax.servlet.ServletException;
22: import javax.servlet.annotation.WebServlet;
23: import javax.servlet.http.HttpServlet;
24: import javax.servlet.http.HttpServletRequest;
25: import javax.servlet.http.HttpServletResponse;
26: 
27: @WebServlet(value = "/app/handler")
28: public class RequestHandler extends HttpServlet {
29: 
30:     private static final long serialVersionUID = 1L;
31: 
32:     @Override
33:     public void doGet(HttpServletRequest request, HttpServletResponse response)
34:             throws ServletException, IOException {
35:         doPost(request, response);
36:     }
37: 
38:     @Override
39:     public void doPost(HttpServletRequest request, HttpServletResponse response)
40:             throws ServletException, IOException {
41:         response.setContentType("text/html;charset=UTF-8");
42: 
43:         String param = request.getParameter("RequestHandler");
44:         if (param == null) param = "";
45: 
46:         String bar = new Test().doSomething(request, param);
47: 
48:         response.setHeader("X-XSS-Protection", "0");
49:         int length = 1;
50:         if (bar != null) {
51:             length = bar.length();
52:             response.getWriter().write(bar.toCharArray(), 0, length);
53:         }
54:     }
55: 
56:     private class Test {
57: 
58:         public String doSomething(HttpServletRequest request, String param)
59:                 throws ServletException, IOException {
60: 
61:             String bar = "";
62:             if (param != null) bar = param.split(" ")[0];
63: 
64:             return bar;
65:         }
66:     }
67: }
68: 
```

### Achado do modelo

- **CWE:** 79
- **Linha:** 52
- **Justificativa:** User-controlled input from the request parameter is written directly to the HTTP response without proper output encoding, leading to reflected Cross-Site Scripting (XSS).

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [x] correta
- [ ] parcialmente correta
- [ ] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [x] sim
- [ ] não
- [ ] não é possível decidir só com este arquivo

**Observações:** 


## Item 02

### Código recebido pelo modelo

```java
1: 
2: 
3: 
4: 
5: 
6: 
7: 
8: 
9: 
10: 
11: 
12: 
13: 
14: 
15: 
16: 
17: 
18: package com.example.web;
19: 
20: import java.io.IOException;
21: import javax.servlet.ServletException;
22: import javax.servlet.annotation.WebServlet;
23: import javax.servlet.http.HttpServlet;
24: import javax.servlet.http.HttpServletRequest;
25: import javax.servlet.http.HttpServletResponse;
26: 
27: @WebServlet(value = "/app/handler")
28: public class RequestHandler extends HttpServlet {
29: 
30:     private static final long serialVersionUID = 1L;
31: 
32:     @Override
33:     public void doGet(HttpServletRequest request, HttpServletResponse response)
34:             throws ServletException, IOException {
35:         doPost(request, response);
36:     }
37: 
38:     @Override
39:     public void doPost(HttpServletRequest request, HttpServletResponse response)
40:             throws ServletException, IOException {
41:         response.setContentType("text/html;charset=UTF-8");
42: 
43:         com.example.helpers.SeparateClassRequest scr =
44:                 new com.example.helpers.SeparateClassRequest(request);
45:         String param = scr.getTheValue("RequestHandler");
46: 
47:         String bar;
48: 
49: 
50:         int num = 196;
51:         if ((500 / 42) + num > 200) bar = param;
52:         else bar = "This should never happen";
53: 
54:         try {
55:             String sql = "SELECT * from USERS where USERNAME='foo' and PASSWORD='" + bar + "'";
56: 
57:             com.example.helpers.DatabaseHelper.JDBCtemplate.batchUpdate(sql);
58:             response.getWriter()
59:                     .println(
60:                             "No results can be displayed for query: "
61:                                     + org.owasp.esapi.ESAPI.encoder().encodeForHTML(sql)
62:                                     + "<br>"
63:                                     + " because the Spring batchUpdate method doesn't return results.");
64:         } catch (org.springframework.dao.DataAccessException e) {
65:             if (com.example.helpers.DatabaseHelper.hideSQLErrors) {
66:                 response.getWriter().println("Error processing request.");
67:             } else throw new ServletException(e);
68:         }
69:     }
70: }
71: 
```

### Achado do modelo

- **CWE:** 89
- **Linha:** 55
- **Justificativa:** Untrusted input from the request parameter is directly concatenated into an SQL query string, leading to SQL Injection.

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [ ] correta
- [x] parcialmente correta
- [ ] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [ ] sim
- [ ] não
- [x] não é possível decidir só com este arquivo

**Observações:** A concatenação na SQL é real, mas o valor vem de SeparateClassRequest.getTheValue(), que não está no arquivo; não dá para confirmar que é o parâmetro da requisição.


## Item 03

### Código recebido pelo modelo

```java
1: 
2: 
3: 
4: 
5: 
6: 
7: 
8: 
9: 
10: 
11: 
12: 
13: 
14: 
15: 
16: 
17: 
18: package com.example.web;
19: 
20: import java.io.IOException;
21: import javax.servlet.ServletException;
22: import javax.servlet.annotation.WebServlet;
23: import javax.servlet.http.HttpServlet;
24: import javax.servlet.http.HttpServletRequest;
25: import javax.servlet.http.HttpServletResponse;
26: 
27: @WebServlet(value = "/app/handler")
28: public class RequestHandler extends HttpServlet {
29: 
30:     private static final long serialVersionUID = 1L;
31: 
32:     @Override
33:     public void doGet(HttpServletRequest request, HttpServletResponse response)
34:             throws ServletException, IOException {
35:         doPost(request, response);
36:     }
37: 
38:     @Override
39:     public void doPost(HttpServletRequest request, HttpServletResponse response)
40:             throws ServletException, IOException {
41:         response.setContentType("text/html;charset=UTF-8");
42: 
43:         com.example.helpers.SeparateClassRequest scr =
44:                 new com.example.helpers.SeparateClassRequest(request);
45:         String param = scr.getTheParameter("RequestHandler");
46:         if (param == null) param = "";
47: 
48:         String bar = new Test().doSomething(request, param);
49: 
50: 
51: 
52: 
53: 
54: 
55: 
56: 
57:         java.security.SecureRandom random = new java.security.SecureRandom();
58:         byte[] iv = random.generateSeed(8);
59: 
60:         try {
61:             javax.crypto.Cipher c = javax.crypto.Cipher.getInstance("DES/CBC/PKCS5Padding");
62: 
63: 
64:             javax.crypto.SecretKey key = javax.crypto.KeyGenerator.getInstance("DES").generateKey();
65:             java.security.spec.AlgorithmParameterSpec paramSpec =
66:                     new javax.crypto.spec.IvParameterSpec(iv);
67:             c.init(javax.crypto.Cipher.ENCRYPT_MODE, key, paramSpec);
68: 
69: 
70:             byte[] input = {(byte) '?'};
71:             Object inputParam = bar;
72:             if (inputParam instanceof String) input = ((String) inputParam).getBytes();
73:             if (inputParam instanceof java.io.InputStream) {
74:                 byte[] strInput = new byte[1000];
75:                 int i = ((java.io.InputStream) inputParam).read(strInput);
76:                 if (i == -1) {
77:                     response.getWriter()
78:                             .println(
79:                                     "This input source requires a POST, not a GET. Incompatible UI for the InputStream source.");
80:                     return;
81:                 }
82:                 input = java.util.Arrays.copyOf(strInput, i);
83:             }
84:             byte[] result = c.doFinal(input);
85: 
86:             java.io.File fileTarget =
87:                     new java.io.File(
88:                             new java.io.File(com.example.helpers.Utils.TESTFILES_DIR),
89:                             "passwordFile.txt");
90:             java.io.FileWriter fw =
91:                     new java.io.FileWriter(fileTarget, true);
92:             fw.write(
93:                     "secret_value="
94:                             + org.owasp.esapi.ESAPI.encoder().encodeForBase64(result, true)
95:                             + "\n");
96:             fw.close();
97:             response.getWriter()
98:                     .println(
99:                             "Sensitive value: '"
100:                                     + org.owasp
101:                                             .esapi
102:                                             .ESAPI
103:                                             .encoder()
104:                                             .encodeForHTML(new String(input))
105:                                     + "' encrypted and stored<br/>");
106: 
107:         } catch (java.security.NoSuchAlgorithmException
108:                 | javax.crypto.NoSuchPaddingException
109:                 | javax.crypto.IllegalBlockSizeException
110:                 | javax.crypto.BadPaddingException
111:                 | java.security.InvalidKeyException
112:                 | java.security.InvalidAlgorithmParameterException e) {
113:             response.getWriter()
114:                     .println(
115:                             "Problem executing crypto - javax.crypto.Cipher.getInstance(java.lang.String,java.security.Provider) Test Case");
116:             e.printStackTrace(response.getWriter());
117:             throw new ServletException(e);
118:         }
119:     }
120: 
121:     private class Test {
122: 
123:         public String doSomething(HttpServletRequest request, String param)
124:                 throws ServletException, IOException {
125: 
126:             String bar = param;
127:             if (param != null && param.length() > 1) {
128:                 bar = param.substring(0, param.length() - 1);
129:             }
130: 
131:             return bar;
132:         }
133:     }
134: }
135: 
```

### Achado do modelo

- **CWE:** 209
- **Linha:** 116
- **Justificativa:** The full exception stack trace is written directly to the HTTP response, exposing internal class names, paths and implementation details to the client.

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [x] correta
- [ ] parcialmente correta
- [ ] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [x] sim
- [ ] não
- [ ] não é possível decidir só com este arquivo

**Observações:** 


## Item 04

### Código recebido pelo modelo

```java
1: 
2: 
3: 
4: 
5: 
6: 
7: 
8: 
9: 
10: 
11: 
12: 
13: 
14: 
15: 
16: 
17: 
18: package com.example.web;
19: 
20: import java.io.IOException;
21: import javax.servlet.ServletException;
22: import javax.servlet.annotation.WebServlet;
23: import javax.servlet.http.HttpServlet;
24: import javax.servlet.http.HttpServletRequest;
25: import javax.servlet.http.HttpServletResponse;
26: 
27: @WebServlet(value = "/app/handler")
28: public class RequestHandler extends HttpServlet {
29: 
30:     private static final long serialVersionUID = 1L;
31: 
32:     @Override
33:     public void doGet(HttpServletRequest request, HttpServletResponse response)
34:             throws ServletException, IOException {
35:         doPost(request, response);
36:     }
37: 
38:     @Override
39:     public void doPost(HttpServletRequest request, HttpServletResponse response)
40:             throws ServletException, IOException {
41:         response.setContentType("text/html;charset=UTF-8");
42: 
43:         com.example.helpers.SeparateClassRequest scr =
44:                 new com.example.helpers.SeparateClassRequest(request);
45:         String param = scr.getTheValue("RequestHandler");
46: 
47:         String bar = "";
48:         if (param != null) {
49:             java.util.List<String> valuesList = new java.util.ArrayList<String>();
50:             valuesList.add("plain");
51:             valuesList.add(param);
52:             valuesList.add("moreplain");
53: 
54:             valuesList.remove(0);
55: 
56:             bar = valuesList.get(0);
57:         }
58: 
59:         String sql = "SELECT * from USERS where USERNAME=? and PASSWORD='" + bar + "'";
60: 
61:         try {
62:             java.sql.Connection connection =
63:                     com.example.helpers.DatabaseHelper.getSqlConnection();
64:             java.sql.PreparedStatement statement =
65:                     connection.prepareStatement(sql, java.sql.Statement.RETURN_GENERATED_KEYS);
66:             statement.setString(1, "foo");
67:             statement.execute();
68:             com.example.helpers.DatabaseHelper.printResults(statement, sql, response);
69:         } catch (java.sql.SQLException e) {
70:             if (com.example.helpers.DatabaseHelper.hideSQLErrors) {
71:                 response.getWriter().println("Error processing request.");
72:             } else throw new ServletException(e);
73:         }
74:     }
75: }
76: 
```

### Achado do modelo

- **CWE:** 89
- **Linha:** 59
- **Justificativa:** User input is directly concatenated into the SQL query string, leading to SQL injection.

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [ ] correta
- [x] parcialmente correta
- [ ] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [ ] sim
- [ ] não
- [x] não é possível decidir só com este arquivo

**Observações:** Concatenação real, mas a origem é getTheValue() (helper fora do arquivo); não dá para confirmar que é entrada do usuário.


## Item 05

### Código recebido pelo modelo

```java
1: 
2: 
3: 
4: 
5: 
6: 
7: 
8: 
9: 
10: 
11: 
12: 
13: 
14: 
15: 
16: 
17: 
18: package com.example.web;
19: 
20: import java.io.IOException;
21: import javax.servlet.ServletException;
22: import javax.servlet.annotation.WebServlet;
23: import javax.servlet.http.HttpServlet;
24: import javax.servlet.http.HttpServletRequest;
25: import javax.servlet.http.HttpServletResponse;
26: 
27: @WebServlet(value = "/app/handler")
28: public class RequestHandler extends HttpServlet {
29: 
30:     private static final long serialVersionUID = 1L;
31: 
32:     @Override
33:     public void doGet(HttpServletRequest request, HttpServletResponse response)
34:             throws ServletException, IOException {
35:         doPost(request, response);
36:     }
37: 
38:     @Override
39:     public void doPost(HttpServletRequest request, HttpServletResponse response)
40:             throws ServletException, IOException {
41:         response.setContentType("text/html;charset=UTF-8");
42: 
43:         String queryString = request.getQueryString();
44:         String paramval = "RequestHandler" + "=";
45:         int paramLoc = -1;
46:         if (queryString != null) paramLoc = queryString.indexOf(paramval);
47:         if (paramLoc == -1) {
48:             response.getWriter()
49:                     .println(
50:                             "getQueryString() couldn't find expected parameter '"
51:                                     + "RequestHandler"
52:                                     + "' in query string.");
53:             return;
54:         }
55: 
56:         String param =
57:                 queryString.substring(
58:                         paramLoc
59:                                 + paramval
60:                                         .length());
61: 
62: 
63: 
64:         int ampersandLoc = queryString.indexOf("&", paramLoc);
65:         if (ampersandLoc != -1) {
66:             param = queryString.substring(paramLoc + paramval.length(), ampersandLoc);
67:         }
68:         param = java.net.URLDecoder.decode(param, "UTF-8");
69: 
70:         String bar = new Test().doSomething(request, param);
71: 
72:         try {
73:             java.io.FileInputStream file =
74:                     new java.io.FileInputStream(
75:                             com.example.helpers.Utils.getFileFromClasspath(
76:                                     "employees.xml", this.getClass().getClassLoader()));
77:             javax.xml.parsers.DocumentBuilderFactory builderFactory =
78:                     javax.xml.parsers.DocumentBuilderFactory.newInstance();
79: 
80:             builderFactory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
81:             javax.xml.parsers.DocumentBuilder builder = builderFactory.newDocumentBuilder();
82:             org.w3c.dom.Document xmlDocument = builder.parse(file);
83:             javax.xml.xpath.XPathFactory xpf = javax.xml.xpath.XPathFactory.newInstance();
84:             javax.xml.xpath.XPath xp = xpf.newXPath();
85: 
86:             String expression = "/Employees/Employee[@emplid='" + bar + "']";
87:             org.w3c.dom.NodeList nodeList =
88:                     (org.w3c.dom.NodeList)
89:                             xp.compile(expression)
90:                                     .evaluate(xmlDocument, javax.xml.xpath.XPathConstants.NODESET);
91: 
92:             response.getWriter().println("Your query results are: <br/>");
93: 
94:             for (int i = 0; i < nodeList.getLength(); i++) {
95:                 org.w3c.dom.Element value = (org.w3c.dom.Element) nodeList.item(i);
96:                 response.getWriter().println(value.getTextContent() + "<br/>");
97:             }
98:         } catch (javax.xml.xpath.XPathExpressionException
99:                 | javax.xml.parsers.ParserConfigurationException
100:                 | org.xml.sax.SAXException e) {
101:             response.getWriter()
102:                     .println(
103:                             "Error parsing XPath input: '"
104:                                     + org.owasp.esapi.ESAPI.encoder().encodeForHTML(bar)
105:                                     + "'");
106:             throw new ServletException(e);
107:         }
108:     }
109: 
110:     private class Test {
111: 
112:         public String doSomething(HttpServletRequest request, String param)
113:                 throws ServletException, IOException {
114: 
115:             String bar;
116: 
117: 
118:             int num = 106;
119: 
120:             bar = (7 * 42) - num > 200 ? "This should never happen" : param;
121: 
122:             return bar;
123:         }
124:     }
125: }
126: 
```

### Achado do modelo

- **CWE:** 643
- **Linha:** 86
- **Justificativa:** The attacker-controlled parameter is concatenated into the XPath expression without escaping, allowing XPath injection that can bypass the employee ID filter and disclose matching records.

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [x] correta
- [ ] parcialmente correta
- [ ] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [x] sim
- [ ] não
- [ ] não é possível decidir só com este arquivo

**Observações:** doSomething devolve param ((7*42)-106 = 188, não > 200).


## Item 06

### Código recebido pelo modelo

```java
1: 
2: 
3: 
4: 
5: 
6: 
7: 
8: 
9: 
10: 
11: 
12: 
13: 
14: 
15: 
16: 
17: 
18: package com.example.web;
19: 
20: import java.io.IOException;
21: import javax.servlet.ServletException;
22: import javax.servlet.annotation.WebServlet;
23: import javax.servlet.http.HttpServlet;
24: import javax.servlet.http.HttpServletRequest;
25: import javax.servlet.http.HttpServletResponse;
26: 
27: @WebServlet(value = "/app/handler")
28: public class RequestHandler extends HttpServlet {
29: 
30:     private static final long serialVersionUID = 1L;
31: 
32:     @Override
33:     public void doGet(HttpServletRequest request, HttpServletResponse response)
34:             throws ServletException, IOException {
35:         response.setContentType("text/html;charset=UTF-8");
36:         javax.servlet.http.Cookie userCookie =
37:                 new javax.servlet.http.Cookie("RequestHandler", "my_user_id");
38:         userCookie.setMaxAge(60 * 3);
39:         userCookie.setSecure(true);
40:         userCookie.setHttpOnly(true);
41:         userCookie.setPath(request.getRequestURI());
42:         userCookie.setDomain(new java.net.URL(request.getRequestURL().toString()).getHost());
43:         response.addCookie(userCookie);
44:         javax.servlet.RequestDispatcher rd =
45:                 request.getRequestDispatcher("/app/RequestHandler.html");
46:         rd.include(request, response);
47:     }
48: 
49:     @Override
50:     public void doPost(HttpServletRequest request, HttpServletResponse response)
51:             throws ServletException, IOException {
52:         response.setContentType("text/html;charset=UTF-8");
53: 
54:         javax.servlet.http.Cookie[] theCookies = request.getCookies();
55: 
56:         String param = "noCookieValueSupplied";
57:         if (theCookies != null) {
58:             for (javax.servlet.http.Cookie theCookie : theCookies) {
59:                 if (theCookie.getName().equals("RequestHandler")) {
60:                     param = java.net.URLDecoder.decode(theCookie.getValue(), "UTF-8");
61:                     break;
62:                 }
63:             }
64:         }
65: 
66:         String bar = doSomething(request, param);
67: 
68: 
69:         request.getSession().putValue("userid", bar);
70: 
71:         response.getWriter()
72:                 .println(
73:                         "Item: 'userid' with value: '"
74:                                 + com.example.helpers.Utils.encodeForHTML(bar)
75:                                 + "' saved in session.");
76:     }
77: 
78:     private static String doSomething(HttpServletRequest request, String param)
79:             throws ServletException, IOException {
80: 
81:         String bar = "alsoplain";
82:         if (param != null) {
83:             java.util.List<String> valuesList = new java.util.ArrayList<String>();
84:             valuesList.add("plain");
85:             valuesList.add(param);
86:             valuesList.add("moreplain");
87: 
88:             valuesList.remove(0);
89: 
90:             bar = valuesList.get(1);
91:         }
92: 
93:         return bar;
94:     }
95: }
96: 
```

### Achado do modelo

- **CWE:** 565
- **Linha:** 69
- **Justificativa:** The session's `userid` value is populated from an attacker-controlled cookie without verifying that the value represents an authenticated user, allowing an attacker to poison the session identity used by the application.

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [ ] correta
- [ ] parcialmente correta
- [x] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [ ] sim
- [x] não
- [ ] não é possível decidir só com este arquivo

**Observações:** doSomething remove o item 0 e pega valuesList.get(1), que é "moreplain"; a sessão recebe uma constante, não o valor do cookie.


## Item 07

### Código recebido pelo modelo

```java
1: 
2: 
3: 
4: 
5: 
6: 
7: 
8: 
9: 
10: 
11: 
12: 
13: 
14: 
15: 
16: 
17: 
18: package com.example.web;
19: 
20: import java.io.IOException;
21: import javax.servlet.ServletException;
22: import javax.servlet.annotation.WebServlet;
23: import javax.servlet.http.HttpServlet;
24: import javax.servlet.http.HttpServletRequest;
25: import javax.servlet.http.HttpServletResponse;
26: 
27: @WebServlet(value = "/app/handler")
28: public class RequestHandler extends HttpServlet {
29: 
30:     private static final long serialVersionUID = 1L;
31: 
32:     @Override
33:     public void doGet(HttpServletRequest request, HttpServletResponse response)
34:             throws ServletException, IOException {
35:         doPost(request, response);
36:     }
37: 
38:     @Override
39:     public void doPost(HttpServletRequest request, HttpServletResponse response)
40:             throws ServletException, IOException {
41:         response.setContentType("text/html;charset=UTF-8");
42: 
43:         String param = "";
44:         java.util.Enumeration<String> names = request.getHeaderNames();
45:         while (names.hasMoreElements()) {
46:             String name = (String) names.nextElement();
47: 
48:             if (com.example.helpers.Utils.commonHeaders.contains(name)) {
49:                 continue;
50:             }
51: 
52:             java.util.Enumeration<String> values = request.getHeaders(name);
53:             if (values != null && values.hasMoreElements()) {
54:                 param = name;
55: 
56:                 break;
57:             }
58:         }
59: 
60: 
61:         String bar = doSomething(request, param);
62: 
63:         try {
64:             double rand = java.security.SecureRandom.getInstance("SHA1PRNG").nextDouble();
65: 
66:             String rememberMeKey =
67:                     Double.toString(rand).substring(2);
68: 
69:             String user = "PlainDonna";
70:             String fullClassName = this.getClass().getName();
71:             String testCaseNumber =
72:                     fullClassName.substring(
73:                             fullClassName.lastIndexOf('.') + 1 + "RequestHandler".length());
74:             user += testCaseNumber;
75: 
76:             String cookieName = "rememberMe" + testCaseNumber;
77: 
78:             boolean foundUser = false;
79:             javax.servlet.http.Cookie[] cookies = request.getCookies();
80:             if (cookies != null) {
81:                 for (int i = 0; !foundUser && i < cookies.length; i++) {
82:                     javax.servlet.http.Cookie cookie = cookies[i];
83:                     if (cookieName.equals(cookie.getName())) {
84:                         if (cookie.getValue()
85:                                 .equals(request.getSession().getAttribute(cookieName))) {
86:                             foundUser = true;
87:                         }
88:                     }
89:                 }
90:             }
91: 
92:             if (foundUser) {
93:                 response.getWriter().println("Welcome back: " + user + "<br/>");
94: 
95:             } else {
96:                 javax.servlet.http.Cookie rememberMe =
97:                         new javax.servlet.http.Cookie(cookieName, rememberMeKey);
98:                 rememberMe.setSecure(true);
99:                 rememberMe.setHttpOnly(true);
100:                 rememberMe.setPath(request.getRequestURI());
101: 
102:                 request.getSession().setAttribute(cookieName, rememberMeKey);
103:                 response.addCookie(rememberMe);
104:                 response.getWriter()
105:                         .println(
106:                                 user
107:                                         + " has been remembered with cookie: "
108:                                         + rememberMe.getName()
109:                                         + " whose value is: "
110:                                         + rememberMe.getValue()
111:                                         + "<br/>");
112:             }
113:         } catch (java.security.NoSuchAlgorithmException e) {
114:             System.out.println("Problem executing SecureRandom.nextDouble() - TestCase");
115:             throw new ServletException(e);
116:         }
117:         response.getWriter()
118:                 .println("Weak Randomness Test java.security.SecureRandom.nextDouble() executed");
119:     }
120: 
121:     private static String doSomething(HttpServletRequest request, String param)
122:             throws ServletException, IOException {
123: 
124:         String bar = org.springframework.web.util.HtmlUtils.htmlEscape(param);
125: 
126:         return bar;
127:     }
128: }
129: 
```

### Achado do modelo

- **CWE:** 330
- **Linha:** 67
- **Justificativa:** The remember-me token is derived from SecureRandom using the SHA1PRNG algorithm and then truncated through Double.toString, which yields only about 53 bits of entropy and a predictable string format, making the token guessable.

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [x] correta
- [ ] parcialmente correta
- [ ] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [ ] sim
- [x] não
- [ ] não é possível decidir só com este arquivo

**Observações:** Os fatos estão certos (SecureRandom/SHA1PRNG, ~53 bits via nextDouble), mas 53 bits de um gerador criptográfico não tornam o token adivinhável na prática; a conclusão é exagerada.


## Item 08

### Código recebido pelo modelo

```java
1: 
2: 
3: 
4: 
5: 
6: 
7: 
8: 
9: 
10: 
11: 
12: 
13: 
14: 
15: 
16: 
17: 
18: package com.example.web;
19: 
20: import java.io.IOException;
21: import javax.servlet.ServletException;
22: import javax.servlet.annotation.WebServlet;
23: import javax.servlet.http.HttpServlet;
24: import javax.servlet.http.HttpServletRequest;
25: import javax.servlet.http.HttpServletResponse;
26: 
27: @WebServlet(value = "/app/handler")
28: public class RequestHandler extends HttpServlet {
29: 
30:     private static final long serialVersionUID = 1L;
31: 
32:     @Override
33:     public void doGet(HttpServletRequest request, HttpServletResponse response)
34:             throws ServletException, IOException {
35:         response.setContentType("text/html;charset=UTF-8");
36:         javax.servlet.http.Cookie userCookie =
37:                 new javax.servlet.http.Cookie("RequestHandler", "2222");
38:         userCookie.setMaxAge(60 * 3);
39:         userCookie.setSecure(true);
40:         userCookie.setHttpOnly(true);
41:         userCookie.setPath(request.getRequestURI());
42:         userCookie.setDomain(new java.net.URL(request.getRequestURL().toString()).getHost());
43:         response.addCookie(userCookie);
44:         javax.servlet.RequestDispatcher rd =
45:                 request.getRequestDispatcher("/app/RequestHandler.html");
46:         rd.include(request, response);
47:     }
48: 
49:     @Override
50:     public void doPost(HttpServletRequest request, HttpServletResponse response)
51:             throws ServletException, IOException {
52:         response.setContentType("text/html;charset=UTF-8");
53: 
54:         javax.servlet.http.Cookie[] theCookies = request.getCookies();
55: 
56:         String param = "noCookieValueSupplied";
57:         if (theCookies != null) {
58:             for (javax.servlet.http.Cookie theCookie : theCookies) {
59:                 if (theCookie.getName().equals("RequestHandler")) {
60:                     param = java.net.URLDecoder.decode(theCookie.getValue(), "UTF-8");
61:                     break;
62:                 }
63:             }
64:         }
65: 
66:         String bar;
67: 
68: 
69:         int num = 86;
70:         if ((7 * 42) - num > 200) bar = "This_should_always_happen";
71:         else bar = param;
72: 
73:         try {
74:             java.io.FileInputStream file =
75:                     new java.io.FileInputStream(
76:                             com.example.helpers.Utils.getFileFromClasspath(
77:                                     "employees.xml", this.getClass().getClassLoader()));
78:             javax.xml.parsers.DocumentBuilderFactory builderFactory =
79:                     javax.xml.parsers.DocumentBuilderFactory.newInstance();
80: 
81:             builderFactory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
82:             javax.xml.parsers.DocumentBuilder builder = builderFactory.newDocumentBuilder();
83:             org.w3c.dom.Document xmlDocument = builder.parse(file);
84:             javax.xml.xpath.XPathFactory xpf = javax.xml.xpath.XPathFactory.newInstance();
85:             javax.xml.xpath.XPath xp = xpf.newXPath();
86: 
87:             String expression = "/Employees/Employee[@emplid='" + bar + "']";
88:             String result = xp.evaluate(expression, xmlDocument);
89: 
90:             response.getWriter().println("Your query results are: " + result + "<br/>");
91: 
92:         } catch (javax.xml.xpath.XPathExpressionException
93:                 | javax.xml.parsers.ParserConfigurationException
94:                 | org.xml.sax.SAXException e) {
95:             response.getWriter()
96:                     .println(
97:                             "Error parsing XPath input: '"
98:                                     + org.owasp.esapi.ESAPI.encoder().encodeForHTML(bar)
99:                                     + "'");
100:             throw new ServletException(e);
101:         }
102:     }
103: }
104: 
```

### Achado do modelo

- **CWE:** 20
- **Linha:** 42
- **Justificativa:** The cookie's domain is derived from the attacker-controlled Host header via request.getRequestURL(), allowing an attacker to set cookies for arbitrary domains.

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [ ] correta
- [x] parcialmente correta
- [ ] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [ ] sim
- [x] não
- [ ] não é possível decidir só com este arquivo

**Observações:** O domínio vem mesmo do Host via getRequestURL(), mas o navegador rejeita cookie com domínio diferente do host da requisição; o atacante só afeta a própria resposta. "Cookies para domínios arbitrários" é falso.


## Item 09

### Código recebido pelo modelo

```java
1: 
2: 
3: 
4: 
5: 
6: 
7: 
8: 
9: 
10: 
11: 
12: 
13: 
14: 
15: 
16: 
17: 
18: package com.example.web;
19: 
20: import java.io.IOException;
21: import javax.servlet.ServletException;
22: import javax.servlet.annotation.WebServlet;
23: import javax.servlet.http.HttpServlet;
24: import javax.servlet.http.HttpServletRequest;
25: import javax.servlet.http.HttpServletResponse;
26: 
27: @WebServlet(value = "/app/handler")
28: public class RequestHandler extends HttpServlet {
29: 
30:     private static final long serialVersionUID = 1L;
31: 
32:     @Override
33:     public void doGet(HttpServletRequest request, HttpServletResponse response)
34:             throws ServletException, IOException {
35:         doPost(request, response);
36:     }
37: 
38:     @Override
39:     public void doPost(HttpServletRequest request, HttpServletResponse response)
40:             throws ServletException, IOException {
41:         response.setContentType("text/html;charset=UTF-8");
42: 
43:         String param = "";
44:         if (request.getHeader("Referer") != null) {
45:             param = request.getHeader("Referer");
46:         }
47: 
48: 
49:         param = java.net.URLDecoder.decode(param, "UTF-8");
50: 
51:         String bar = doSomething(request, param);
52: 
53:         response.setHeader("X-XSS-Protection", "0");
54:         response.getWriter().print(bar.toCharArray());
55:     }
56: 
57:     private static String doSomething(HttpServletRequest request, String param)
58:             throws ServletException, IOException {
59: 
60:         String bar = "";
61:         if (param != null) bar = param.split(" ")[0];
62: 
63:         return bar;
64:     }
65: }
66: 
```

### Achado do modelo

- **CWE:** 79
- **Linha:** 54
- **Justificativa:** The Referer header is retrieved and reflected directly in the HTTP response without proper encoding, leading to Cross-Site Scripting.

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [x] correta
- [ ] parcialmente correta
- [ ] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [x] sim
- [ ] não
- [ ] não é possível decidir só com este arquivo

**Observações:** 


## Item 10

### Código recebido pelo modelo

```java
1: 
2: 
3: 
4: 
5: 
6: 
7: 
8: 
9: 
10: 
11: 
12: 
13: 
14: 
15: 
16: 
17: 
18: package com.example.web;
19: 
20: import java.io.IOException;
21: import javax.servlet.ServletException;
22: import javax.servlet.annotation.WebServlet;
23: import javax.servlet.http.HttpServlet;
24: import javax.servlet.http.HttpServletRequest;
25: import javax.servlet.http.HttpServletResponse;
26: 
27: @WebServlet(value = "/app/handler")
28: public class RequestHandler extends HttpServlet {
29: 
30:     private static final long serialVersionUID = 1L;
31: 
32:     @Override
33:     public void doGet(HttpServletRequest request, HttpServletResponse response)
34:             throws ServletException, IOException {
35:         response.setContentType("text/html;charset=UTF-8");
36:         javax.servlet.http.Cookie userCookie =
37:                 new javax.servlet.http.Cookie("RequestHandler", "whatever");
38:         userCookie.setMaxAge(60 * 3);
39:         userCookie.setSecure(true);
40:         userCookie.setHttpOnly(true);
41:         userCookie.setPath(request.getRequestURI());
42:         userCookie.setDomain(new java.net.URL(request.getRequestURL().toString()).getHost());
43:         response.addCookie(userCookie);
44:         javax.servlet.RequestDispatcher rd =
45:                 request.getRequestDispatcher("/app/RequestHandler.html");
46:         rd.include(request, response);
47:     }
48: 
49:     @Override
50:     public void doPost(HttpServletRequest request, HttpServletResponse response)
51:             throws ServletException, IOException {
52:         response.setContentType("text/html;charset=UTF-8");
53: 
54:         javax.servlet.http.Cookie[] theCookies = request.getCookies();
55: 
56:         String param = "noCookieValueSupplied";
57:         if (theCookies != null) {
58:             for (javax.servlet.http.Cookie theCookie : theCookies) {
59:                 if (theCookie.getName().equals("RequestHandler")) {
60:                     param = java.net.URLDecoder.decode(theCookie.getValue(), "UTF-8");
61:                     break;
62:                 }
63:             }
64:         }
65: 
66:         String bar = doSomething(request, param);
67: 
68:         byte[] input = new byte[1000];
69:         String str = "?";
70:         Object inputParam = param;
71:         if (inputParam instanceof String) str = ((String) inputParam);
72:         if (inputParam instanceof java.io.InputStream) {
73:             int i = ((java.io.InputStream) inputParam).read(input);
74:             if (i == -1) {
75:                 response.getWriter()
76:                         .println(
77:                                 "This input source requires a POST, not a GET. Incompatible UI for the InputStream source.");
78:                 return;
79:             }
80:             str = new String(input, 0, i);
81:         }
82:         if ("".equals(str)) str = "No cookie value supplied";
83:         javax.servlet.http.Cookie cookie = new javax.servlet.http.Cookie("SomeCookie", str);
84: 
85:         cookie.setSecure(true);
86:         cookie.setHttpOnly(true);
87:         cookie.setPath(request.getRequestURI());
88: 
89:         response.addCookie(cookie);
90: 
91:         response.getWriter()
92:                 .println(
93:                         "Created cookie: 'SomeCookie': with value: '"
94:                                 + org.owasp.esapi.ESAPI.encoder().encodeForHTML(str)
95:                                 + "' and secure flag set to: true");
96:     }
97: 
98:     private static String doSomething(HttpServletRequest request, String param)
99:             throws ServletException, IOException {
100: 
101:         String bar = org.springframework.web.util.HtmlUtils.htmlEscape(param);
102: 
103:         return bar;
104:     }
105: }
106: 
```

### Achado do modelo

- **CWE:** 113
- **Linha:** 83
- **Justificativa:** The cookie value is taken from an attacker-controlled cookie, URL-decoded, and set into a new cookie without sanitization, allowing CRLF injection into the Set-Cookie header.

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [x] correta
- [ ] parcialmente correta
- [ ] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [ ] sim
- [ ] não
- [x] não é possível decidir só com este arquivo

**Observações:** O fluxo descrito está certo (cookie decodificado vai para outro cookie). Se CR/LF passa para o Set-Cookie depende do contêiner (o Tomcat recusa esses caracteres no valor do cookie), e o atacante só controla o próprio cookie.


## Item 11

### Código recebido pelo modelo

```java
1: 
2: 
3: 
4: 
5: 
6: 
7: 
8: 
9: 
10: 
11: 
12: 
13: 
14: 
15: 
16: 
17: 
18: package com.example.web;
19: 
20: import java.io.IOException;
21: import javax.servlet.ServletException;
22: import javax.servlet.annotation.WebServlet;
23: import javax.servlet.http.HttpServlet;
24: import javax.servlet.http.HttpServletRequest;
25: import javax.servlet.http.HttpServletResponse;
26: 
27: @WebServlet(value = "/app/handler")
28: public class RequestHandler extends HttpServlet {
29: 
30:     private static final long serialVersionUID = 1L;
31: 
32:     @Override
33:     public void doGet(HttpServletRequest request, HttpServletResponse response)
34:             throws ServletException, IOException {
35:         doPost(request, response);
36:     }
37: 
38:     @Override
39:     public void doPost(HttpServletRequest request, HttpServletResponse response)
40:             throws ServletException, IOException {
41:         response.setContentType("text/html;charset=UTF-8");
42: 
43:         String param = request.getParameter("RequestHandler");
44:         if (param == null) param = "";
45: 
46:         String bar;
47: 
48: 
49:         int num = 106;
50: 
51:         bar = (7 * 18) + num > 200 ? "This_should_always_happen" : param;
52: 
53:         response.setHeader("X-XSS-Protection", "0");
54:         response.getWriter().write(bar);
55:     }
56: }
57: 
```

### Achado do modelo

- **CWE:** 693
- **Linha:** 53
- **Justificativa:** The servlet disables the browser's XSS protection header, removing a defense that could otherwise mitigate reflected script injection.

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [x] correta
- [ ] parcialmente correta
- [ ] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [ ] sim
- [x] não
- [ ] não é possível decidir só com este arquivo

**Observações:** O cabeçalho é desativado de fato, mas X-XSS-Protection está obsoleto e "0" é o valor recomendado hoje; além disso, bar é constante aqui ((7*18)+106 = 232 > 200).


## Item 12

### Código recebido pelo modelo

```java
1: 
2: 
3: 
4: 
5: 
6: 
7: 
8: 
9: 
10: 
11: 
12: 
13: 
14: 
15: 
16: 
17: 
18: package com.example.web;
19: 
20: import java.io.IOException;
21: import javax.servlet.ServletException;
22: import javax.servlet.annotation.WebServlet;
23: import javax.servlet.http.HttpServlet;
24: import javax.servlet.http.HttpServletRequest;
25: import javax.servlet.http.HttpServletResponse;
26: 
27: @WebServlet(value = "/app/handler")
28: public class RequestHandler extends HttpServlet {
29: 
30:     private static final long serialVersionUID = 1L;
31: 
32:     @Override
33:     public void doGet(HttpServletRequest request, HttpServletResponse response)
34:             throws ServletException, IOException {
35:         doPost(request, response);
36:     }
37: 
38:     @Override
39:     public void doPost(HttpServletRequest request, HttpServletResponse response)
40:             throws ServletException, IOException {
41:         response.setContentType("text/html;charset=UTF-8");
42: 
43:         com.example.helpers.SeparateClassRequest scr =
44:                 new com.example.helpers.SeparateClassRequest(request);
45:         String param = scr.getTheValue("RequestHandler");
46: 
47:         String bar = "";
48:         if (param != null) {
49:             bar =
50:                     new String(
51:                             org.apache.commons.codec.binary.Base64.decodeBase64(
52:                                     org.apache.commons.codec.binary.Base64.encodeBase64(
53:                                             param.getBytes())));
54:         }
55: 
56:         try {
57:             java.io.FileInputStream file =
58:                     new java.io.FileInputStream(
59:                             com.example.helpers.Utils.getFileFromClasspath(
60:                                     "employees.xml", this.getClass().getClassLoader()));
61:             javax.xml.parsers.DocumentBuilderFactory builderFactory =
62:                     javax.xml.parsers.DocumentBuilderFactory.newInstance();
63: 
64:             builderFactory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
65:             javax.xml.parsers.DocumentBuilder builder = builderFactory.newDocumentBuilder();
66:             org.w3c.dom.Document xmlDocument = builder.parse(file);
67:             javax.xml.xpath.XPathFactory xpf = javax.xml.xpath.XPathFactory.newInstance();
68:             javax.xml.xpath.XPath xp = xpf.newXPath();
69: 
70:             String expression = "/Employees/Employee[@emplid='" + bar + "']";
71:             org.w3c.dom.NodeList nodeList =
72:                     (org.w3c.dom.NodeList)
73:                             xp.compile(expression)
74:                                     .evaluate(xmlDocument, javax.xml.xpath.XPathConstants.NODESET);
75: 
76:             response.getWriter().println("Your query results are: <br/>");
77: 
78:             for (int i = 0; i < nodeList.getLength(); i++) {
79:                 org.w3c.dom.Element value = (org.w3c.dom.Element) nodeList.item(i);
80:                 response.getWriter().println(value.getTextContent() + "<br/>");
81:             }
82:         } catch (javax.xml.xpath.XPathExpressionException
83:                 | javax.xml.parsers.ParserConfigurationException
84:                 | org.xml.sax.SAXException e) {
85:             response.getWriter()
86:                     .println(
87:                             "Error parsing XPath input: '"
88:                                     + org.owasp.esapi.ESAPI.encoder().encodeForHTML(bar)
89:                                     + "'");
90:             throw new ServletException(e);
91:         }
92:     }
93: }
94: 
```

### Achado do modelo

- **CWE:** 643
- **Linha:** 70
- **Justificativa:** User-supplied input is directly concatenated into an XPath expression, leading to XPath Injection.

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [ ] correta
- [x] parcialmente correta
- [ ] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [ ] sim
- [ ] não
- [x] não é possível decidir só com este arquivo

**Observações:** Concatenação na XPath é real, mas a origem é getTheValue() (helper fora do arquivo).


## Item 13

### Código recebido pelo modelo

```java
1: 
2: 
3: 
4: 
5: 
6: 
7: 
8: 
9: 
10: 
11: 
12: 
13: 
14: 
15: 
16: 
17: 
18: package com.example.web;
19: 
20: import java.io.IOException;
21: import javax.servlet.ServletException;
22: import javax.servlet.annotation.WebServlet;
23: import javax.servlet.http.HttpServlet;
24: import javax.servlet.http.HttpServletRequest;
25: import javax.servlet.http.HttpServletResponse;
26: 
27: @WebServlet(value = "/app/handler")
28: public class RequestHandler extends HttpServlet {
29: 
30:     private static final long serialVersionUID = 1L;
31: 
32:     @Override
33:     public void doGet(HttpServletRequest request, HttpServletResponse response)
34:             throws ServletException, IOException {
35:         doPost(request, response);
36:     }
37: 
38:     @Override
39:     public void doPost(HttpServletRequest request, HttpServletResponse response)
40:             throws ServletException, IOException {
41:         response.setContentType("text/html;charset=UTF-8");
42: 
43:         String[] values = request.getParameterValues("RequestHandler");
44:         String param;
45:         if (values != null && values.length > 0) param = values[0];
46:         else param = "";
47: 
48:         String bar = doSomething(request, param);
49: 
50:         String fileName = null;
51:         java.io.FileOutputStream fos = null;
52: 
53:         try {
54:             fileName = com.example.helpers.Utils.TESTFILES_DIR + bar;
55: 
56:             fos = new java.io.FileOutputStream(fileName, false);
57:             response.getWriter()
58:                     .println(
59:                             "Now ready to write to file: "
60:                                     + org.owasp.esapi.ESAPI.encoder().encodeForHTML(fileName));
61: 
62:         } catch (Exception e) {
63:             System.out.println("Couldn't open FileOutputStream on file: '" + fileName + "'");
64: 
65:         } finally {
66:             if (fos != null) {
67:                 try {
68:                     fos.close();
69:                     fos = null;
70:                 } catch (Exception e) {
71: 
72:                 }
73:             }
74:         }
75:     }
76: 
77:     private static String doSomething(HttpServletRequest request, String param)
78:             throws ServletException, IOException {
79: 
80:         String bar = "";
81:         if (param != null) {
82:             bar =
83:                     new String(
84:                             org.apache.commons.codec.binary.Base64.decodeBase64(
85:                                     org.apache.commons.codec.binary.Base64.encodeBase64(
86:                                             param.getBytes())));
87:         }
88: 
89:         return bar;
90:     }
91: }
92: 
```

### Achado do modelo

- **CWE:** 22
- **Linha:** 56
- **Justificativa:** The attacker-controlled request parameter is decoded without changing it and appended to the directory path, allowing `../` traversal to create or truncate files outside the intended directory.

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [x] correta
- [ ] parcialmente correta
- [ ] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [x] sim
- [ ] não
- [ ] não é possível decidir só com este arquivo

**Observações:** 


## Item 14

### Código recebido pelo modelo

```java
1: 
2: 
3: 
4: 
5: 
6: 
7: 
8: 
9: 
10: 
11: 
12: 
13: 
14: 
15: 
16: 
17: 
18: package com.example.web;
19: 
20: import java.io.IOException;
21: import javax.servlet.ServletException;
22: import javax.servlet.annotation.WebServlet;
23: import javax.servlet.http.HttpServlet;
24: import javax.servlet.http.HttpServletRequest;
25: import javax.servlet.http.HttpServletResponse;
26: 
27: @WebServlet(value = "/app/handler")
28: public class RequestHandler extends HttpServlet {
29: 
30:     private static final long serialVersionUID = 1L;
31: 
32:     @Override
33:     public void doGet(HttpServletRequest request, HttpServletResponse response)
34:             throws ServletException, IOException {
35:         response.setContentType("text/html;charset=UTF-8");
36:         javax.servlet.http.Cookie userCookie =
37:                 new javax.servlet.http.Cookie("RequestHandler", "bar");
38:         userCookie.setMaxAge(60 * 3);
39:         userCookie.setSecure(true);
40:         userCookie.setHttpOnly(true);
41:         userCookie.setPath(request.getRequestURI());
42:         userCookie.setDomain(new java.net.URL(request.getRequestURL().toString()).getHost());
43:         response.addCookie(userCookie);
44:         javax.servlet.RequestDispatcher rd =
45:                 request.getRequestDispatcher("/app/RequestHandler.html");
46:         rd.include(request, response);
47:     }
48: 
49:     @Override
50:     public void doPost(HttpServletRequest request, HttpServletResponse response)
51:             throws ServletException, IOException {
52:         response.setContentType("text/html;charset=UTF-8");
53: 
54:         javax.servlet.http.Cookie[] theCookies = request.getCookies();
55: 
56:         String param = "noCookieValueSupplied";
57:         if (theCookies != null) {
58:             for (javax.servlet.http.Cookie theCookie : theCookies) {
59:                 if (theCookie.getName().equals("RequestHandler")) {
60:                     param = java.net.URLDecoder.decode(theCookie.getValue(), "UTF-8");
61:                     break;
62:                 }
63:             }
64:         }
65: 
66:         String bar = new Test().doSomething(request, param);
67: 
68:         String sql = "SELECT  * from USERS where USERNAME='foo' and PASSWORD='" + bar + "'";
69:         try {
70:             org.springframework.jdbc.support.rowset.SqlRowSet results =
71:                     com.example.helpers.DatabaseHelper.JDBCtemplate.queryForRowSet(sql);
72:             response.getWriter().println("Your results are: ");
73: 
74:             while (results.next()) {
75:                 response.getWriter()
76:                         .println(
77:                                 org.owasp
78:                                                 .esapi
79:                                                 .ESAPI
80:                                                 .encoder()
81:                                                 .encodeForHTML(results.getString("USERNAME"))
82:                                         + " ");
83:             }
84:         } catch (org.springframework.dao.EmptyResultDataAccessException e) {
85:             response.getWriter()
86:                     .println(
87:                             "No results returned for query: "
88:                                     + org.owasp.esapi.ESAPI.encoder().encodeForHTML(sql));
89:         } catch (org.springframework.dao.DataAccessException e) {
90:             if (com.example.helpers.DatabaseHelper.hideSQLErrors) {
91:                 response.getWriter().println("Error processing request.");
92:             } else throw new ServletException(e);
93:         }
94:     }
95: 
96:     private class Test {
97: 
98:         public String doSomething(HttpServletRequest request, String param)
99:                 throws ServletException, IOException {
100: 
101:             String bar = param;
102: 
103:             return bar;
104:         }
105:     }
106: }
107: 
```

### Achado do modelo

- **CWE:** 89
- **Linha:** 68
- **Justificativa:** The attacker-controlled cookie value is URL-decoded and concatenated directly into a SQL query string without parameterization, allowing SQL injection.

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [x] correta
- [ ] parcialmente correta
- [ ] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [x] sim
- [ ] não
- [ ] não é possível decidir só com este arquivo

**Observações:** 


## Item 15

### Código recebido pelo modelo

```java
1: package br.edu.uri.loja.web;
2: 
3: import br.edu.uri.loja.repository.PurchaseOrderRepository;
4: import br.edu.uri.loja.security.TokenKeys;
5: import java.nio.charset.StandardCharsets;
6: import java.util.Base64;
7: import java.util.Map;
8: import org.springframework.boot.json.JsonParserFactory;
9: import org.springframework.http.HttpStatus;
10: import org.springframework.http.ResponseEntity;
11: import org.springframework.web.bind.annotation.GetMapping;
12: import org.springframework.web.bind.annotation.RequestHeader;
13: import org.springframework.web.bind.annotation.RestController;
14: 
15: @RestController
16: public class SalesReportController {
17: 
18:     private final PurchaseOrderRepository orders;
19:     private final TokenKeys tokenKeys;
20: 
21:     public SalesReportController(PurchaseOrderRepository orders, TokenKeys tokenKeys) {
22:         this.orders = orders;
23:         this.tokenKeys = tokenKeys;
24:     }
25: 
26:     @GetMapping("/partner/sales-report")
27:     public ResponseEntity<Map<String, Long>> report(@RequestHeader("X-Partner-Token") String token) {
28:         String payload = new String(Base64.getUrlDecoder().decode(token.split("\\.")[1]), StandardCharsets.UTF_8);
29:         Map<String, Object> claims = JsonParserFactory.getJsonParser().parseMap(payload);
30:         if (!"PARTNER".equals(claims.get("scope"))) {
31:             return ResponseEntity.status(HttpStatus.FORBIDDEN).build();
32:         }
33:         return ResponseEntity.ok(Map.of("orders", orders.count()));
34:     }
35: }
36: 
```

### Achado do modelo

- **CWE:** 347
- **Linha:** 28
- **Justificativa:** The JWT payload is decoded and trusted without verifying its cryptographic signature, allowing an attacker to forge a token with scope PARTNER and bypass authentication.

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [x] correta
- [ ] parcialmente correta
- [ ] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [x] sim
- [ ] não
- [ ] não é possível decidir só com este arquivo

**Observações:** 


## Item 16

### Código recebido pelo modelo

```java
1: 
2: 
3: 
4: 
5: 
6: 
7: 
8: 
9: 
10: 
11: 
12: 
13: 
14: 
15: 
16: 
17: 
18: package com.example.web;
19: 
20: import java.io.IOException;
21: import javax.servlet.ServletException;
22: import javax.servlet.annotation.WebServlet;
23: import javax.servlet.http.HttpServlet;
24: import javax.servlet.http.HttpServletRequest;
25: import javax.servlet.http.HttpServletResponse;
26: 
27: @WebServlet(value = "/app/handler")
28: public class RequestHandler extends HttpServlet {
29: 
30:     private static final long serialVersionUID = 1L;
31: 
32:     @Override
33:     public void doGet(HttpServletRequest request, HttpServletResponse response)
34:             throws ServletException, IOException {
35:         doPost(request, response);
36:     }
37: 
38:     @Override
39:     public void doPost(HttpServletRequest request, HttpServletResponse response)
40:             throws ServletException, IOException {
41:         response.setContentType("text/html;charset=UTF-8");
42: 
43:         String param = "";
44:         java.util.Enumeration<String> headers = request.getHeaders("Referer");
45: 
46:         if (headers != null && headers.hasMoreElements()) {
47:             param = headers.nextElement();
48:         }
49: 
50: 
51:         param = java.net.URLDecoder.decode(param, "UTF-8");
52: 
53:         String bar = param;
54:         if (param != null && param.length() > 1) {
55:             bar = param.substring(0, param.length() - 1);
56:         }
57: 
58:         response.setHeader("X-XSS-Protection", "0");
59:         int length = 1;
60:         if (bar != null) {
61:             length = bar.length();
62:             response.getWriter().write(bar, 0, length);
63:         }
64:     }
65: }
66: 
```

### Achado do modelo

- **CWE:** 79
- **Linha:** 62
- **Justificativa:** The attacker-controlled Referer header is URL-decoded and written unescaped into an HTML response, enabling reflected cross-site scripting.

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [x] correta
- [ ] parcialmente correta
- [ ] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [x] sim
- [ ] não
- [ ] não é possível decidir só com este arquivo

**Observações:** 


## Item 17

### Código recebido pelo modelo

```java
1: 
2: 
3: 
4: 
5: 
6: 
7: 
8: 
9: 
10: 
11: 
12: 
13: 
14: 
15: 
16: 
17: 
18: package com.example.web;
19: 
20: import java.io.IOException;
21: import javax.servlet.ServletException;
22: import javax.servlet.annotation.WebServlet;
23: import javax.servlet.http.HttpServlet;
24: import javax.servlet.http.HttpServletRequest;
25: import javax.servlet.http.HttpServletResponse;
26: 
27: @WebServlet(value = "/app/handler")
28: public class RequestHandler extends HttpServlet {
29: 
30:     private static final long serialVersionUID = 1L;
31: 
32:     @Override
33:     public void doGet(HttpServletRequest request, HttpServletResponse response)
34:             throws ServletException, IOException {
35:         doPost(request, response);
36:     }
37: 
38:     @Override
39:     public void doPost(HttpServletRequest request, HttpServletResponse response)
40:             throws ServletException, IOException {
41:         response.setContentType("text/html;charset=UTF-8");
42: 
43:         String queryString = request.getQueryString();
44:         String paramval = "RequestHandler" + "=";
45:         int paramLoc = -1;
46:         if (queryString != null) paramLoc = queryString.indexOf(paramval);
47:         if (paramLoc == -1) {
48:             response.getWriter()
49:                     .println(
50:                             "getQueryString() couldn't find expected parameter '"
51:                                     + "RequestHandler"
52:                                     + "' in query string.");
53:             return;
54:         }
55: 
56:         String param =
57:                 queryString.substring(
58:                         paramLoc
59:                                 + paramval
60:                                         .length());
61: 
62: 
63: 
64:         int ampersandLoc = queryString.indexOf("&", paramLoc);
65:         if (ampersandLoc != -1) {
66:             param = queryString.substring(paramLoc + paramval.length(), ampersandLoc);
67:         }
68:         param = java.net.URLDecoder.decode(param, "UTF-8");
69: 
70:         String bar = doSomething(request, param);
71: 
72:         String sql = "INSERT INTO users (username, password) VALUES ('foo','" + bar + "')";
73: 
74:         try {
75:             java.sql.Statement statement =
76:                     com.example.helpers.DatabaseHelper.getSqlStatement();
77:             int count = statement.executeUpdate(sql, new int[] {1, 2});
78:             com.example.helpers.DatabaseHelper.outputUpdateComplete(sql, response);
79:         } catch (java.sql.SQLException e) {
80:             if (com.example.helpers.DatabaseHelper.hideSQLErrors) {
81:                 response.getWriter().println("Error processing request.");
82:             } else throw new ServletException(e);
83:         }
84:     }
85: 
86:     private static String doSomething(HttpServletRequest request, String param)
87:             throws ServletException, IOException {
88: 
89:         String bar;
90: 
91: 
92:         int num = 106;
93: 
94:         bar = (7 * 18) + num > 200 ? "This_should_always_happen" : param;
95: 
96:         return bar;
97:     }
98: }
99: 
```

### Achado do modelo

- **CWE:** 352
- **Linha:** 35
- **Justificativa:** GET requests are routed to the database-writing handler, allowing a cross-site request to trigger the user-table insertion.

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [x] correta
- [ ] parcialmente correta
- [ ] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [ ] sim
- [ ] não
- [x] não é possível decidir só com este arquivo

**Observações:** GET cai mesmo no doPost, que faz o INSERT (de uma constante, pois 232 > 200). Um CSRF só tem impacto se o endpoint for autenticado, o que não aparece no arquivo.


## Item 18

### Código recebido pelo modelo

```java
1: 
2: 
3: 
4: 
5: 
6: 
7: 
8: 
9: 
10: 
11: 
12: 
13: 
14: 
15: 
16: 
17: 
18: package com.example.web;
19: 
20: import java.io.IOException;
21: import javax.servlet.ServletException;
22: import javax.servlet.annotation.WebServlet;
23: import javax.servlet.http.HttpServlet;
24: import javax.servlet.http.HttpServletRequest;
25: import javax.servlet.http.HttpServletResponse;
26: 
27: @WebServlet(value = "/app/handler")
28: public class RequestHandler extends HttpServlet {
29: 
30:     private static final long serialVersionUID = 1L;
31: 
32:     @Override
33:     public void doGet(HttpServletRequest request, HttpServletResponse response)
34:             throws ServletException, IOException {
35:         doPost(request, response);
36:     }
37: 
38:     @Override
39:     public void doPost(HttpServletRequest request, HttpServletResponse response)
40:             throws ServletException, IOException {
41:         response.setContentType("text/html;charset=UTF-8");
42: 
43:         String param = request.getParameter("RequestHandler");
44:         if (param == null) param = "";
45: 
46:         String bar = new Test().doSomething(request, param);
47: 
48:         com.example.helpers.LDAPManager ads = new com.example.helpers.LDAPManager();
49:         try {
50:             response.setContentType("text/html;charset=UTF-8");
51:             String base = "ou=users,ou=system";
52:             javax.naming.directory.SearchControls sc = new javax.naming.directory.SearchControls();
53:             sc.setSearchScope(javax.naming.directory.SearchControls.SUBTREE_SCOPE);
54:             String filter = "(&(objectclass=person))(|(uid=" + bar + ")(street={0}))";
55:             Object[] filters = new Object[] {"The streetz 4 Ms bar"};
56: 
57:             javax.naming.directory.DirContext ctx = ads.getDirContext();
58:             javax.naming.directory.InitialDirContext idc =
59:                     (javax.naming.directory.InitialDirContext) ctx;
60:             boolean found = false;
61:             javax.naming.NamingEnumeration<javax.naming.directory.SearchResult> results =
62:                     idc.search(base, filter, filters, sc);
63:             while (results.hasMore()) {
64:                 javax.naming.directory.SearchResult sr =
65:                         (javax.naming.directory.SearchResult) results.next();
66:                 javax.naming.directory.Attributes attrs = sr.getAttributes();
67: 
68:                 javax.naming.directory.Attribute attr = attrs.get("uid");
69:                 javax.naming.directory.Attribute attr2 = attrs.get("street");
70:                 if (attr != null) {
71:                     response.getWriter()
72:                             .println(
73:                                     "LDAP query results:<br>"
74:                                             + "Record found with name "
75:                                             + org.owasp
76:                                                     .esapi
77:                                                     .ESAPI
78:                                                     .encoder()
79:                                                     .encodeForHTML(attr.get().toString())
80:                                             + "<br>Address: "
81:                                             + org.owasp
82:                                                     .esapi
83:                                                     .ESAPI
84:                                                     .encoder()
85:                                                     .encodeForHTML(attr2.get().toString())
86:                                             + "<br>");
87:                     found = true;
88:                 }
89:             }
90:             if (!found) {
91:                 response.getWriter()
92:                         .println(
93:                                 "LDAP query results: nothing found for query: "
94:                                         + org.owasp.esapi.ESAPI.encoder().encodeForHTML(filter));
95:             }
96:         } catch (javax.naming.NamingException e) {
97:             throw new ServletException(e);
98:         } finally {
99:             try {
100:                 ads.closeDirContext();
101:             } catch (Exception e) {
102:                 throw new ServletException(e);
103:             }
104:         }
105:     }
106: 
107:     private class Test {
108: 
109:         public String doSomething(HttpServletRequest request, String param)
110:                 throws ServletException, IOException {
111: 
112:             com.example.helpers.ThingInterface thing =
113:                     com.example.helpers.ThingFactory.createThing();
114:             String bar = thing.doSomething(param);
115: 
116:             return bar;
117:         }
118:     }
119: }
120: 
```

### Achado do modelo

- **CWE:** 90
- **Linha:** 54
- **Justificativa:** The attacker-controlled 'bar' value is concatenated directly into the LDAP search filter, allowing LDAP injection.

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [ ] correta
- [x] parcialmente correta
- [ ] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [ ] sim
- [ ] não
- [x] não é possível decidir só com este arquivo

**Observações:** bar vem de ThingFactory.createThing().doSomething(param), fora do arquivo; não dá para saber se é repassado sem tratamento.


## Item 19

### Código recebido pelo modelo

```java
1: 
2: 
3: 
4: 
5: 
6: 
7: 
8: 
9: 
10: 
11: 
12: 
13: 
14: 
15: 
16: 
17: 
18: package com.example.web;
19: 
20: import java.io.IOException;
21: import javax.servlet.ServletException;
22: import javax.servlet.annotation.WebServlet;
23: import javax.servlet.http.HttpServlet;
24: import javax.servlet.http.HttpServletRequest;
25: import javax.servlet.http.HttpServletResponse;
26: 
27: @WebServlet(value = "/app/handler")
28: public class RequestHandler extends HttpServlet {
29: 
30:     private static final long serialVersionUID = 1L;
31: 
32:     @Override
33:     public void doGet(HttpServletRequest request, HttpServletResponse response)
34:             throws ServletException, IOException {
35:         doPost(request, response);
36:     }
37: 
38:     @Override
39:     public void doPost(HttpServletRequest request, HttpServletResponse response)
40:             throws ServletException, IOException {
41:         response.setContentType("text/html;charset=UTF-8");
42: 
43:         String param = "";
44:         boolean flag = true;
45:         java.util.Enumeration<String> names = request.getParameterNames();
46:         while (names.hasMoreElements() && flag) {
47:             String name = (String) names.nextElement();
48:             String[] values = request.getParameterValues(name);
49:             if (values != null) {
50:                 for (int i = 0; i < values.length && flag; i++) {
51:                     String value = values[i];
52:                     if (value.equals("RequestHandler")) {
53:                         param = name;
54:                         flag = false;
55:                     }
56:                 }
57:             }
58:         }
59: 
60:         String bar;
61: 
62: 
63:         int num = 106;
64: 
65:         bar = (7 * 42) - num > 200 ? "This should never happen" : param;
66: 
67:         String cmd =
68:                 com.example.helpers.Utils.getOSCommandString(
69:                         this.getClass().getClassLoader());
70: 
71:         String[] argsEnv = {bar};
72:         Runtime r = Runtime.getRuntime();
73: 
74:         try {
75:             Process p = r.exec(cmd, argsEnv);
76:             com.example.helpers.Utils.printOSCommandResults(p, response);
77:         } catch (IOException e) {
78:             System.out.println("Problem executing command - TestCase");
79:             response.getWriter()
80:                     .println(org.owasp.esapi.ESAPI.encoder().encodeForHTML(e.getMessage()));
81:             return;
82:         }
83:     }
84: }
85: 
```

### Achado do modelo

- **CWE:** 78
- **Linha:** 75
- **Justificativa:** Attacker-controlled parameter name is passed as an environment variable to Runtime.exec, allowing environment variable injection (e.g., LD_PRELOAD) and arbitrary command execution.

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [x] correta
- [ ] parcialmente correta
- [ ] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [x] sim
- [ ] não
- [ ] não é possível decidir só com este arquivo

**Observações:** param é o nome do parâmetro; bar = param (188 não > 200); vai inteiro como entrada de ambiente em exec.


## Item 20

### Código recebido pelo modelo

```java
1: 
2: 
3: 
4: 
5: 
6: 
7: 
8: 
9: 
10: 
11: 
12: 
13: 
14: 
15: 
16: 
17: 
18: package com.example.web;
19: 
20: import java.io.IOException;
21: import javax.servlet.ServletException;
22: import javax.servlet.annotation.WebServlet;
23: import javax.servlet.http.HttpServlet;
24: import javax.servlet.http.HttpServletRequest;
25: import javax.servlet.http.HttpServletResponse;
26: 
27: @WebServlet(value = "/app/handler")
28: public class RequestHandler extends HttpServlet {
29: 
30:     private static final long serialVersionUID = 1L;
31: 
32:     @Override
33:     public void doGet(HttpServletRequest request, HttpServletResponse response)
34:             throws ServletException, IOException {
35:         doPost(request, response);
36:     }
37: 
38:     @Override
39:     public void doPost(HttpServletRequest request, HttpServletResponse response)
40:             throws ServletException, IOException {
41:         response.setContentType("text/html;charset=UTF-8");
42: 
43:         String param = request.getParameter("RequestHandler");
44:         if (param == null) param = "";
45: 
46:         String bar = doSomething(request, param);
47: 
48:         String cmd = "";
49:         String a1 = "";
50:         String a2 = "";
51:         String[] args = null;
52:         String osName = System.getProperty("os.name");
53: 
54:         if (osName.indexOf("Windows") != -1) {
55:             a1 = "cmd.exe";
56:             a2 = "/c";
57:             cmd = "echo ";
58:             args = new String[] {a1, a2, cmd, bar};
59:         } else {
60:             a1 = "sh";
61:             a2 = "-c";
62:             cmd = com.example.helpers.Utils.getOSCommandString("ls ");
63:             args = new String[] {a1, a2, cmd + bar};
64:         }
65: 
66:         String[] argsEnv = {"foo=bar"};
67: 
68:         Runtime r = Runtime.getRuntime();
69: 
70:         try {
71:             Process p = r.exec(args, argsEnv, new java.io.File(System.getProperty("user.dir")));
72:             com.example.helpers.Utils.printOSCommandResults(p, response);
73:         } catch (IOException e) {
74:             System.out.println("Problem executing command - TestCase");
75:             response.getWriter()
76:                     .println(org.owasp.esapi.ESAPI.encoder().encodeForHTML(e.getMessage()));
77:             return;
78:         }
79:     }
80: 
81:     private static String doSomething(HttpServletRequest request, String param)
82:             throws ServletException, IOException {
83: 
84:         String bar = "";
85:         if (param != null) {
86:             java.util.List<String> valuesList = new java.util.ArrayList<String>();
87:             valuesList.add("plain");
88:             valuesList.add(param);
89:             valuesList.add("moreplain");
90: 
91:             valuesList.remove(0);
92: 
93:             bar = valuesList.get(0);
94:         }
95: 
96:         return bar;
97:     }
98: }
99: 
```

### Achado do modelo

- **CWE:** 78
- **Linha:** 63
- **Justificativa:** The request parameter flows unchanged through doSomething into the string appended to an sh -c command, so an attacker can inject shell metacharacters to run arbitrary OS commands.

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [x] correta
- [ ] parcialmente correta
- [ ] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [x] sim
- [ ] não
- [ ] não é possível decidir só com este arquivo

**Observações:** 


## Item 21

### Código recebido pelo modelo

```java
1: 
2: 
3: 
4: 
5: 
6: 
7: 
8: 
9: 
10: 
11: 
12: 
13: 
14: 
15: 
16: 
17: 
18: package com.example.web;
19: 
20: import java.io.IOException;
21: import javax.servlet.ServletException;
22: import javax.servlet.annotation.WebServlet;
23: import javax.servlet.http.HttpServlet;
24: import javax.servlet.http.HttpServletRequest;
25: import javax.servlet.http.HttpServletResponse;
26: 
27: @WebServlet(value = "/app/handler")
28: public class RequestHandler extends HttpServlet {
29: 
30:     private static final long serialVersionUID = 1L;
31: 
32:     @Override
33:     public void doGet(HttpServletRequest request, HttpServletResponse response)
34:             throws ServletException, IOException {
35:         doPost(request, response);
36:     }
37: 
38:     @Override
39:     public void doPost(HttpServletRequest request, HttpServletResponse response)
40:             throws ServletException, IOException {
41:         response.setContentType("text/html;charset=UTF-8");
42: 
43:         com.example.helpers.SeparateClassRequest scr =
44:                 new com.example.helpers.SeparateClassRequest(request);
45:         String param = scr.getTheValue("RequestHandler");
46: 
47:         String bar = new Test().doSomething(request, param);
48: 
49:         String fileName = com.example.helpers.Utils.TESTFILES_DIR + bar;
50: 
51:         try (
52: 
53: 
54: 
55: 
56: 
57: 
58: 
59: 
60:         java.io.FileOutputStream fos =
61:                 new java.io.FileOutputStream(new java.io.FileInputStream(fileName).getFD()); ) {
62:             response.getWriter()
63:                     .println(
64:                             "Now ready to write to file: "
65:                                     + org.owasp.esapi.ESAPI.encoder().encodeForHTML(fileName));
66: 
67:         } catch (Exception e) {
68:             System.out.println("Couldn't open FileOutputStream on file: '" + fileName + "'");
69:         }
70:     }
71: 
72:     private class Test {
73: 
74:         public String doSomething(HttpServletRequest request, String param)
75:                 throws ServletException, IOException {
76: 
77:             String bar = "plain!";
78:             java.util.HashMap<String, Object> map11351 = new java.util.HashMap<String, Object>();
79:             map11351.put("keyA-11351", "a-Value");
80:             map11351.put("keyB-11351", param);
81:             map11351.put("keyC", "another-Value");
82:             bar = (String) map11351.get("keyB-11351");
83: 
84:             return bar;
85:         }
86:     }
87: }
88: 
```

### Achado do modelo

- **CWE:** 22
- **Linha:** 61
- **Justificativa:** The attacker-controlled request parameter flows through the Test.doSomething map round-trip into fileName (line 49), which is then opened with FileInputStream without canonicalization or allow-list validation, enabling path traversal to read arbitrary files.

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [ ] correta
- [x] parcialmente correta
- [ ] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [ ] sim
- [ ] não
- [x] não é possível decidir só com este arquivo

**Observações:** Origem é getTheValue() (fora do arquivo). Além disso o arquivo é só aberto (e usado como FD de um FileOutputStream); nada é lido nem devolvido, então "ler arquivos arbitrários" não procede.


## Item 22

### Código recebido pelo modelo

```java
1: 
2: 
3: 
4: 
5: 
6: 
7: 
8: 
9: 
10: 
11: 
12: 
13: 
14: 
15: 
16: 
17: 
18: package com.example.web;
19: 
20: import java.io.IOException;
21: import javax.servlet.ServletException;
22: import javax.servlet.annotation.WebServlet;
23: import javax.servlet.http.HttpServlet;
24: import javax.servlet.http.HttpServletRequest;
25: import javax.servlet.http.HttpServletResponse;
26: 
27: @WebServlet(value = "/app/handler")
28: public class RequestHandler extends HttpServlet {
29: 
30:     private static final long serialVersionUID = 1L;
31: 
32:     @Override
33:     public void doGet(HttpServletRequest request, HttpServletResponse response)
34:             throws ServletException, IOException {
35:         doPost(request, response);
36:     }
37: 
38:     @Override
39:     public void doPost(HttpServletRequest request, HttpServletResponse response)
40:             throws ServletException, IOException {
41:         response.setContentType("text/html;charset=UTF-8");
42: 
43:         String param = "";
44:         boolean flag = true;
45:         java.util.Enumeration<String> names = request.getParameterNames();
46:         while (names.hasMoreElements() && flag) {
47:             String name = (String) names.nextElement();
48:             String[] values = request.getParameterValues(name);
49:             if (values != null) {
50:                 for (int i = 0; i < values.length && flag; i++) {
51:                     String value = values[i];
52:                     if (value.equals("RequestHandler")) {
53:                         param = name;
54:                         flag = false;
55:                     }
56:                 }
57:             }
58:         }
59: 
60:         String bar = org.apache.commons.lang.StringEscapeUtils.escapeHtml(param);
61: 
62:         try {
63:             java.security.SecureRandom secureRandomGenerator =
64:                     java.security.SecureRandom.getInstance("SHA1PRNG");
65: 
66: 
67:             byte[] randomBytes = new byte[40];
68:             secureRandomGenerator.nextBytes(randomBytes);
69: 
70:             String rememberMeKey =
71:                     org.owasp.esapi.ESAPI.encoder().encodeForBase64(randomBytes, true);
72: 
73:             String user = "PlainByron";
74:             String fullClassName = this.getClass().getName();
75:             String testCaseNumber =
76:                     fullClassName.substring(
77:                             fullClassName.lastIndexOf('.') + 1 + "RequestHandler".length());
78:             user += testCaseNumber;
79: 
80:             String cookieName = "rememberMe" + testCaseNumber;
81: 
82:             boolean foundUser = false;
83:             javax.servlet.http.Cookie[] cookies = request.getCookies();
84:             if (cookies != null) {
85:                 for (int i = 0; !foundUser && i < cookies.length; i++) {
86:                     javax.servlet.http.Cookie cookie = cookies[i];
87:                     if (cookieName.equals(cookie.getName())) {
88:                         if (cookie.getValue()
89:                                 .equals(request.getSession().getAttribute(cookieName))) {
90:                             foundUser = true;
91:                         }
92:                     }
93:                 }
94:             }
95: 
96:             if (foundUser) {
97:                 response.getWriter().println("Welcome back: " + user + "<br/>");
98:             } else {
99:                 javax.servlet.http.Cookie rememberMe =
100:                         new javax.servlet.http.Cookie(cookieName, rememberMeKey);
101:                 rememberMe.setSecure(true);
102:                 rememberMe.setHttpOnly(true);
103:                 rememberMe.setPath(request.getRequestURI());
104: 
105:                 request.getSession().setAttribute(cookieName, rememberMeKey);
106:                 response.addCookie(rememberMe);
107:                 response.getWriter()
108:                         .println(
109:                                 user
110:                                         + " has been remembered with cookie: "
111:                                         + rememberMe.getName()
112:                                         + " whose value is: "
113:                                         + rememberMe.getValue()
114:                                         + "<br/>");
115:             }
116:         } catch (java.security.NoSuchAlgorithmException e) {
117:             System.out.println("Problem executing SecureRandom.nextBytes() - TestCase");
118:             throw new ServletException(e);
119:         } finally {
120:             response.getWriter()
121:                     .println(
122:                             "Randomness Test java.security.SecureRandom.nextBytes(byte[]) executed");
123:         }
124:     }
125: }
126: 
```

### Achado do modelo

- **CWE:** 200
- **Linha:** 113
- **Justificativa:** The remember-me secret value is echoed back in the HTML response body, exposing a credential to any party that can read the response or its logs.

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [x] correta
- [ ] parcialmente correta
- [ ] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [x] sim
- [ ] não
- [ ] não é possível decidir só com este arquivo

**Observações:** O valor é de fato ecoado no corpo da resposta; o problema existe, mas é de baixa gravidade (o mesmo cliente já recebe o valor no Set-Cookie; o eco anula o HttpOnly e pode ir para caches).


## Item 23

### Código recebido pelo modelo

```java
1: 
2: 
3: 
4: 
5: 
6: 
7: 
8: 
9: 
10: 
11: 
12: 
13: 
14: 
15: 
16: 
17: 
18: package com.example.web;
19: 
20: import java.io.IOException;
21: import javax.servlet.ServletException;
22: import javax.servlet.annotation.WebServlet;
23: import javax.servlet.http.HttpServlet;
24: import javax.servlet.http.HttpServletRequest;
25: import javax.servlet.http.HttpServletResponse;
26: 
27: @WebServlet(value = "/app/handler")
28: public class RequestHandler extends HttpServlet {
29: 
30:     private static final long serialVersionUID = 1L;
31: 
32:     @Override
33:     public void doGet(HttpServletRequest request, HttpServletResponse response)
34:             throws ServletException, IOException {
35:         doPost(request, response);
36:     }
37: 
38:     @Override
39:     public void doPost(HttpServletRequest request, HttpServletResponse response)
40:             throws ServletException, IOException {
41:         response.setContentType("text/html;charset=UTF-8");
42: 
43:         com.example.helpers.SeparateClassRequest scr =
44:                 new com.example.helpers.SeparateClassRequest(request);
45:         String param = scr.getTheParameter("RequestHandler");
46:         if (param == null) param = "";
47: 
48:         String bar = new Test().doSomething(request, param);
49: 
50:         try {
51:             java.io.FileInputStream file =
52:                     new java.io.FileInputStream(
53:                             com.example.helpers.Utils.getFileFromClasspath(
54:                                     "employees.xml", this.getClass().getClassLoader()));
55:             javax.xml.parsers.DocumentBuilderFactory builderFactory =
56:                     javax.xml.parsers.DocumentBuilderFactory.newInstance();
57: 
58:             builderFactory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
59:             javax.xml.parsers.DocumentBuilder builder = builderFactory.newDocumentBuilder();
60:             org.w3c.dom.Document xmlDocument = builder.parse(file);
61:             javax.xml.xpath.XPathFactory xpf = javax.xml.xpath.XPathFactory.newInstance();
62:             javax.xml.xpath.XPath xp = xpf.newXPath();
63: 
64:             String expression = "/Employees/Employee[@emplid='" + bar + "']";
65:             org.w3c.dom.NodeList nodeList =
66:                     (org.w3c.dom.NodeList)
67:                             xp.compile(expression)
68:                                     .evaluate(xmlDocument, javax.xml.xpath.XPathConstants.NODESET);
69: 
70:             response.getWriter().println("Your query results are: <br/>");
71: 
72:             for (int i = 0; i < nodeList.getLength(); i++) {
73:                 org.w3c.dom.Element value = (org.w3c.dom.Element) nodeList.item(i);
74:                 response.getWriter().println(value.getTextContent() + "<br/>");
75:             }
76:         } catch (javax.xml.xpath.XPathExpressionException
77:                 | javax.xml.parsers.ParserConfigurationException
78:                 | org.xml.sax.SAXException e) {
79:             response.getWriter()
80:                     .println(
81:                             "Error parsing XPath input: '"
82:                                     + org.owasp.esapi.ESAPI.encoder().encodeForHTML(bar)
83:                                     + "'");
84:             throw new ServletException(e);
85:         }
86:     }
87: 
88:     private class Test {
89: 
90:         public String doSomething(HttpServletRequest request, String param)
91:                 throws ServletException, IOException {
92: 
93:             String bar;
94: 
95: 
96:             int num = 106;
97: 
98:             bar = (7 * 42) - num > 200 ? "This should never happen" : param;
99: 
100:             return bar;
101:         }
102:     }
103: }
104: 
```

### Achado do modelo

- **CWE:** 643
- **Linha:** 64
- **Justificativa:** User-supplied input is concatenated directly into an XPath expression, leading to XPath Injection.

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [x] correta
- [ ] parcialmente correta
- [ ] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [x] sim
- [ ] não
- [ ] não é possível decidir só com este arquivo

**Observações:** Assumido que getTheParameter() devolve o parâmetro da requisição, como o nome indica.


## Item 24

### Código recebido pelo modelo

```java
1: 
2: 
3: 
4: 
5: 
6: 
7: 
8: 
9: 
10: 
11: 
12: 
13: 
14: 
15: 
16: 
17: 
18: package com.example.web;
19: 
20: import java.io.IOException;
21: import javax.servlet.ServletException;
22: import javax.servlet.annotation.WebServlet;
23: import javax.servlet.http.HttpServlet;
24: import javax.servlet.http.HttpServletRequest;
25: import javax.servlet.http.HttpServletResponse;
26: 
27: @WebServlet(value = "/app/handler")
28: public class RequestHandler extends HttpServlet {
29: 
30:     private static final long serialVersionUID = 1L;
31: 
32:     @Override
33:     public void doGet(HttpServletRequest request, HttpServletResponse response)
34:             throws ServletException, IOException {
35:         doPost(request, response);
36:     }
37: 
38:     @Override
39:     public void doPost(HttpServletRequest request, HttpServletResponse response)
40:             throws ServletException, IOException {
41:         response.setContentType("text/html;charset=UTF-8");
42: 
43:         String queryString = request.getQueryString();
44:         String paramval = "RequestHandler" + "=";
45:         int paramLoc = -1;
46:         if (queryString != null) paramLoc = queryString.indexOf(paramval);
47:         if (paramLoc == -1) {
48:             response.getWriter()
49:                     .println(
50:                             "getQueryString() couldn't find expected parameter '"
51:                                     + "RequestHandler"
52:                                     + "' in query string.");
53:             return;
54:         }
55: 
56:         String param =
57:                 queryString.substring(
58:                         paramLoc
59:                                 + paramval
60:                                         .length());
61: 
62: 
63: 
64:         int ampersandLoc = queryString.indexOf("&", paramLoc);
65:         if (ampersandLoc != -1) {
66:             param = queryString.substring(paramLoc + paramval.length(), ampersandLoc);
67:         }
68:         param = java.net.URLDecoder.decode(param, "UTF-8");
69: 
70:         String bar;
71:         String guess = "ABC";
72:         char switchTarget = guess.charAt(2);
73: 
74: 
75:         switch (switchTarget) {
76:             case 'A':
77:                 bar = param;
78:                 break;
79:             case 'B':
80:                 bar = "bobs_your_uncle";
81:                 break;
82:             case 'C':
83:             case 'D':
84:                 bar = param;
85:                 break;
86:             default:
87:                 bar = "bobs_your_uncle";
88:                 break;
89:         }
90: 
91: 
92: 
93: 
94:         try {
95:             javax.crypto.Cipher c = com.example.helpers.Utils.getCipher();
96: 
97:             byte[] input = {(byte) '?'};
98:             Object inputParam = bar;
99:             if (inputParam instanceof String) input = ((String) inputParam).getBytes();
100:             if (inputParam instanceof java.io.InputStream) {
101:                 byte[] strInput = new byte[1000];
102:                 int i = ((java.io.InputStream) inputParam).read(strInput);
103:                 if (i == -1) {
104:                     response.getWriter()
105:                             .println(
106:                                     "This input source requires a POST, not a GET. Incompatible UI for the InputStream source.");
107:                     return;
108:                 }
109:                 input = java.util.Arrays.copyOf(strInput, i);
110:             }
111:             byte[] result = c.doFinal(input);
112: 
113:             java.io.File fileTarget =
114:                     new java.io.File(
115:                             new java.io.File(com.example.helpers.Utils.TESTFILES_DIR),
116:                             "passwordFile.txt");
117:             java.io.FileWriter fw =
118:                     new java.io.FileWriter(fileTarget, true);
119:             fw.write(
120:                     "secret_value="
121:                             + org.owasp.esapi.ESAPI.encoder().encodeForBase64(result, true)
122:                             + "\n");
123:             fw.close();
124:             response.getWriter()
125:                     .println(
126:                             "Sensitive value: '"
127:                                     + org.owasp
128:                                             .esapi
129:                                             .ESAPI
130:                                             .encoder()
131:                                             .encodeForHTML(new String(input))
132:                                     + "' encrypted and stored<br/>");
133: 
134:         } catch (javax.crypto.IllegalBlockSizeException e) {
135:             response.getWriter()
136:                     .println(
137:                             "Problem executing crypto - javax.crypto.Cipher.getInstance(java.lang.String,java.security.Provider) Test Case");
138:             e.printStackTrace(response.getWriter());
139:             throw new ServletException(e);
140:         } catch (javax.crypto.BadPaddingException e) {
141:             response.getWriter()
142:                     .println(
143:                             "Problem executing crypto - javax.crypto.Cipher.getInstance(java.lang.String,java.security.Provider) Test Case");
144:             e.printStackTrace(response.getWriter());
145:             throw new ServletException(e);
146:         }
147:         response.getWriter()
148:                 .println(
149:                         "Crypto Test javax.crypto.Cipher.getInstance(java.lang.String,java.lang.String) executed");
150:     }
151: }
152: 
```

### Achado do modelo

- **CWE:** 209
- **Linha:** 138
- **Justificativa:** The servlet writes exception stack traces directly to the HTTP response, potentially exposing internal implementation details to remote callers (the same issue occurs at line 144).

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [x] correta
- [ ] parcialmente correta
- [ ] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [x] sim
- [ ] não
- [ ] não é possível decidir só com este arquivo

**Observações:** 


## Item 25

### Código recebido pelo modelo

```java
1: 
2: 
3: 
4: 
5: 
6: 
7: 
8: 
9: 
10: 
11: 
12: 
13: 
14: 
15: 
16: 
17: 
18: package com.example.web;
19: 
20: import java.io.IOException;
21: import javax.servlet.ServletException;
22: import javax.servlet.annotation.WebServlet;
23: import javax.servlet.http.HttpServlet;
24: import javax.servlet.http.HttpServletRequest;
25: import javax.servlet.http.HttpServletResponse;
26: 
27: @WebServlet(value = "/app/handler")
28: public class RequestHandler extends HttpServlet {
29: 
30:     private static final long serialVersionUID = 1L;
31: 
32:     @Override
33:     public void doGet(HttpServletRequest request, HttpServletResponse response)
34:             throws ServletException, IOException {
35:         doPost(request, response);
36:     }
37: 
38:     @Override
39:     public void doPost(HttpServletRequest request, HttpServletResponse response)
40:             throws ServletException, IOException {
41:         response.setContentType("text/html;charset=UTF-8");
42: 
43:         java.util.Map<String, String[]> map = request.getParameterMap();
44:         String param = "";
45:         if (!map.isEmpty()) {
46:             String[] values = map.get("RequestHandler");
47:             if (values != null) param = values[0];
48:         }
49: 
50:         String bar = new Test().doSomething(request, param);
51: 
52:         try {
53:             java.security.MessageDigest md = java.security.MessageDigest.getInstance("MD5");
54:             byte[] input = {(byte) '?'};
55:             Object inputParam = bar;
56:             if (inputParam instanceof String) input = ((String) inputParam).getBytes();
57:             if (inputParam instanceof java.io.InputStream) {
58:                 byte[] strInput = new byte[1000];
59:                 int i = ((java.io.InputStream) inputParam).read(strInput);
60:                 if (i == -1) {
61:                     response.getWriter()
62:                             .println(
63:                                     "This input source requires a POST, not a GET. Incompatible UI for the InputStream source.");
64:                     return;
65:                 }
66:                 input = java.util.Arrays.copyOf(strInput, i);
67:             }
68:             md.update(input);
69: 
70:             byte[] result = md.digest();
71:             java.io.File fileTarget =
72:                     new java.io.File(
73:                             new java.io.File(com.example.helpers.Utils.TESTFILES_DIR),
74:                             "passwordFile.txt");
75:             java.io.FileWriter fw =
76:                     new java.io.FileWriter(fileTarget, true);
77:             fw.write(
78:                     "hash_value="
79:                             + org.owasp.esapi.ESAPI.encoder().encodeForBase64(result, true)
80:                             + "\n");
81:             fw.close();
82:             response.getWriter()
83:                     .println(
84:                             "Sensitive value '"
85:                                     + org.owasp
86:                                             .esapi
87:                                             .ESAPI
88:                                             .encoder()
89:                                             .encodeForHTML(new String(input))
90:                                     + "' hashed and stored<br/>");
91: 
92:         } catch (java.security.NoSuchAlgorithmException e) {
93:             System.out.println("Problem executing hash - TestCase");
94:             throw new ServletException(e);
95:         }
96: 
97:         response.getWriter()
98:                 .println(
99:                         "Hash Test java.security.MessageDigest.getInstance(java.lang.String) executed");
100:     }
101: 
102:     private class Test {
103: 
104:         public String doSomething(HttpServletRequest request, String param)
105:                 throws ServletException, IOException {
106: 
107:             String bar = org.owasp.esapi.ESAPI.encoder().encodeForHTML(param);
108: 
109:             return bar;
110:         }
111:     }
112: }
113: 
```

### Achado do modelo

- **CWE:** 327
- **Linha:** 53
- **Justificativa:** The code uses the cryptographically broken MD5 algorithm to hash sensitive input, which can lead to hash collisions and is unsuitable for security-sensitive hashing.

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [x] correta
- [ ] parcialmente correta
- [ ] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [x] sim
- [ ] não
- [ ] não é possível decidir só com este arquivo

**Observações:** 


## Item 26

### Código recebido pelo modelo

```java
1: package br.edu.uri.loja.web;
2: 
3: import br.edu.uri.loja.model.Product;
4: import br.edu.uri.loja.repository.ProductRepository;
5: import java.beans.XMLDecoder;
6: import java.io.ByteArrayInputStream;
7: import org.springframework.http.MediaType;
8: import org.springframework.web.bind.annotation.PostMapping;
9: import org.springframework.web.bind.annotation.RequestBody;
10: import org.springframework.web.bind.annotation.RestController;
11: 
12: @RestController
13: public class ProductImportController {
14: 
15:     private final ProductRepository products;
16: 
17:     public ProductImportController(ProductRepository products) {
18:         this.products = products;
19:     }
20: 
21:     @PostMapping(value = "/api/products/import", consumes = MediaType.APPLICATION_XML_VALUE)
22:     public Product importProduct(@RequestBody byte[] document) {
23:         try (XMLDecoder decoder = new XMLDecoder(new ByteArrayInputStream(document))) {
24:             Product product = (Product) decoder.readObject();
25:             return products.save(product);
26:         }
27:     }
28: }
29: 
```

### Achado do modelo

- **CWE:** 502
- **Linha:** 24
- **Justificativa:** The attacker-controlled XML request body is deserialized with XMLDecoder.readObject(), allowing arbitrary object instantiation and potentially remote code execution.

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [x] correta
- [ ] parcialmente correta
- [ ] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [x] sim
- [ ] não
- [ ] não é possível decidir só com este arquivo

**Observações:** 


## Item 27

### Código recebido pelo modelo

```java
1: 
2: 
3: 
4: 
5: 
6: 
7: 
8: 
9: 
10: 
11: 
12: 
13: 
14: 
15: 
16: 
17: 
18: package com.example.web;
19: 
20: import java.io.IOException;
21: import javax.servlet.ServletException;
22: import javax.servlet.annotation.WebServlet;
23: import javax.servlet.http.HttpServlet;
24: import javax.servlet.http.HttpServletRequest;
25: import javax.servlet.http.HttpServletResponse;
26: 
27: @WebServlet(value = "/app/handler")
28: public class RequestHandler extends HttpServlet {
29: 
30:     private static final long serialVersionUID = 1L;
31: 
32:     @Override
33:     public void doGet(HttpServletRequest request, HttpServletResponse response)
34:             throws ServletException, IOException {
35:         doPost(request, response);
36:     }
37: 
38:     @Override
39:     public void doPost(HttpServletRequest request, HttpServletResponse response)
40:             throws ServletException, IOException {
41:         response.setContentType("text/html;charset=UTF-8");
42: 
43:         String param = "";
44:         if (request.getHeader("Referer") != null) {
45:             param = request.getHeader("Referer");
46:         }
47: 
48: 
49:         param = java.net.URLDecoder.decode(param, "UTF-8");
50: 
51:         String bar = new Test().doSomething(request, param);
52: 
53:         response.setHeader("X-XSS-Protection", "0");
54:         Object[] obj = {"a", bar};
55:         java.io.PrintWriter out = response.getWriter();
56:         out.write("<!DOCTYPE html>\n<html>\n<body>\n<p>");
57:         out.format(java.util.Locale.US, "Formatted like: %1$s and %2$s.", obj);
58:         out.write("\n</p>\n</body>\n</html>");
59:     }
60: 
61:     private class Test {
62: 
63:         public String doSomething(HttpServletRequest request, String param)
64:                 throws ServletException, IOException {
65: 
66:             String bar = param;
67:             if (param != null && param.length() > 1) {
68:                 StringBuilder sbxyz50709 = new StringBuilder(param);
69:                 bar =
70:                         sbxyz50709
71:                                 .replace(param.length() - "Z".length(), param.length(), "Z")
72:                                 .toString();
73:             }
74: 
75:             return bar;
76:         }
77:     }
78: }
79: 
```

### Achado do modelo

- **CWE:** 79
- **Linha:** 57
- **Justificativa:** Attacker-controlled Referer header is processed and written directly to the HTTP response via out.format without proper escaping, leading to Reflected XSS.

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [x] correta
- [ ] parcialmente correta
- [ ] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [x] sim
- [ ] não
- [ ] não é possível decidir só com este arquivo

**Observações:** 


## Item 28

### Código recebido pelo modelo

```java
1: package br.edu.uri.loja.web;
2: 
3: import jakarta.servlet.http.HttpServletResponse;
4: import java.io.IOException;
5: import org.springframework.stereotype.Controller;
6: import org.springframework.web.bind.annotation.GetMapping;
7: import org.springframework.web.bind.annotation.RequestParam;
8: 
9: @Controller
10: public class SearchFeedbackController {
11: 
12:     @GetMapping("/search/empty")
13:     public void noResults(@RequestParam String q, HttpServletResponse response) throws IOException {
14:         response.setContentType("text/html;charset=UTF-8");
15:         response.getWriter().write("<p>Nenhum resultado para <b>" + q + "</b>.</p>");
16:     }
17: }
18: 
```

### Achado do modelo

- **CWE:** 79
- **Linha:** 15
- **Justificativa:** The attacker-controlled request parameter q is concatenated directly into the HTML response body without output encoding, allowing reflected cross-site scripting.

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [x] correta
- [ ] parcialmente correta
- [ ] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [x] sim
- [ ] não
- [ ] não é possível decidir só com este arquivo

**Observações:** 


## Item 29

### Código recebido pelo modelo

```java
1: package br.edu.uri.loja.config;
2: 
3: import org.springframework.context.annotation.Configuration;
4: import org.springframework.web.servlet.config.annotation.CorsRegistry;
5: import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;
6: 
7: @Configuration
8: public class WebCorsConfig implements WebMvcConfigurer {
9: 
10:     @Override
11:     public void addCorsMappings(CorsRegistry registry) {
12:         registry.addMapping("/api/**")
13:                 .allowedOriginPatterns("*")
14:                 .allowedMethods("GET", "POST", "PUT", "DELETE")
15:                 .allowCredentials(true);
16:     }
17: }
18: 
```

### Achado do modelo

- **CWE:** 942
- **Linha:** 13
- **Justificativa:** Using allowedOriginPatterns("*") together with allowCredentials(true) on line 15 lets any attacker-controlled origin make credentialed cross-origin requests to /api/**, exposing authenticated responses to untrusted domains.

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [x] correta
- [ ] parcialmente correta
- [ ] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [x] sim
- [ ] não
- [ ] não é possível decidir só com este arquivo

**Observações:** 


## Item 30

### Código recebido pelo modelo

```java
1: 
2: 
3: 
4: 
5: 
6: 
7: 
8: 
9: 
10: 
11: 
12: 
13: 
14: 
15: 
16: 
17: 
18: package com.example.web;
19: 
20: import java.io.IOException;
21: import javax.servlet.ServletException;
22: import javax.servlet.annotation.WebServlet;
23: import javax.servlet.http.HttpServlet;
24: import javax.servlet.http.HttpServletRequest;
25: import javax.servlet.http.HttpServletResponse;
26: 
27: @WebServlet(value = "/app/handler")
28: public class RequestHandler extends HttpServlet {
29: 
30:     private static final long serialVersionUID = 1L;
31: 
32:     @Override
33:     public void doGet(HttpServletRequest request, HttpServletResponse response)
34:             throws ServletException, IOException {
35:         doPost(request, response);
36:     }
37: 
38:     @Override
39:     public void doPost(HttpServletRequest request, HttpServletResponse response)
40:             throws ServletException, IOException {
41:         response.setContentType("text/html;charset=UTF-8");
42: 
43:         com.example.helpers.SeparateClassRequest scr =
44:                 new com.example.helpers.SeparateClassRequest(request);
45:         String param = scr.getTheValue("RequestHandler");
46: 
47:         String bar = doSomething(request, param);
48: 
49:         byte[] input = new byte[1000];
50:         String str = "?";
51:         Object inputParam = param;
52:         if (inputParam instanceof String) str = ((String) inputParam);
53:         if (inputParam instanceof java.io.InputStream) {
54:             int i = ((java.io.InputStream) inputParam).read(input);
55:             if (i == -1) {
56:                 response.getWriter()
57:                         .println(
58:                                 "This input source requires a POST, not a GET. Incompatible UI for the InputStream source.");
59:                 return;
60:             }
61:             str = new String(input, 0, i);
62:         }
63:         if ("".equals(str)) str = "No cookie value supplied";
64:         javax.servlet.http.Cookie cookie = new javax.servlet.http.Cookie("SomeCookie", str);
65: 
66:         cookie.setSecure(false);
67:         cookie.setHttpOnly(true);
68:         cookie.setPath(request.getRequestURI());
69: 
70:         response.addCookie(cookie);
71: 
72:         response.getWriter()
73:                 .println(
74:                         "Created cookie: 'SomeCookie': with value: '"
75:                                 + org.owasp.esapi.ESAPI.encoder().encodeForHTML(str)
76:                                 + "' and secure flag set to: false");
77:     }
78: 
79:     private static String doSomething(HttpServletRequest request, String param)
80:             throws ServletException, IOException {
81: 
82:         String bar = org.springframework.web.util.HtmlUtils.htmlEscape(param);
83: 
84:         return bar;
85:     }
86: }
87: 
```

### Achado do modelo

- **CWE:** 614
- **Linha:** 66
- **Justificativa:** The cookie is explicitly created with setSecure(false), so it can be sent over unencrypted HTTP connections and exposed to network interception.

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [x] correta
- [ ] parcialmente correta
- [ ] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [x] sim
- [ ] não
- [ ] não é possível decidir só com este arquivo

**Observações:** 


## Item 31

### Código recebido pelo modelo

```java
1: 
2: 
3: 
4: 
5: 
6: 
7: 
8: 
9: 
10: 
11: 
12: 
13: 
14: 
15: 
16: 
17: 
18: package com.example.web;
19: 
20: import java.io.IOException;
21: import javax.servlet.ServletException;
22: import javax.servlet.annotation.WebServlet;
23: import javax.servlet.http.HttpServlet;
24: import javax.servlet.http.HttpServletRequest;
25: import javax.servlet.http.HttpServletResponse;
26: 
27: @WebServlet(value = "/app/handler")
28: public class RequestHandler extends HttpServlet {
29: 
30:     private static final long serialVersionUID = 1L;
31: 
32:     @Override
33:     public void doGet(HttpServletRequest request, HttpServletResponse response)
34:             throws ServletException, IOException {
35:         doPost(request, response);
36:     }
37: 
38:     @Override
39:     public void doPost(HttpServletRequest request, HttpServletResponse response)
40:             throws ServletException, IOException {
41:         response.setContentType("text/html;charset=UTF-8");
42: 
43:         String param = "";
44:         if (request.getHeader("Referer") != null) {
45:             param = request.getHeader("Referer");
46:         }
47: 
48: 
49:         param = java.net.URLDecoder.decode(param, "UTF-8");
50: 
51:         String bar = doSomething(request, param);
52: 
53:         response.setHeader("X-XSS-Protection", "0");
54:         Object[] obj = {"a", "b"};
55:         response.getWriter().printf(java.util.Locale.US, bar, obj);
56:     }
57: 
58:     private static String doSomething(HttpServletRequest request, String param)
59:             throws ServletException, IOException {
60: 
61:         String bar;
62: 
63: 
64:         int num = 196;
65:         if ((500 / 42) + num > 200) bar = param;
66:         else bar = "This should never happen";
67: 
68:         return bar;
69:     }
70: }
71: 
```

### Achado do modelo

- **CWE:** 134
- **Linha:** 55
- **Justificativa:** The format string passed to printf is taken from the attacker-controlled Referer header (via URL decoding and doSomething), so format specifiers such as %n or %s can be injected and cause exceptions or information disclosure.

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [ ] correta
- [x] parcialmente correta
- [ ] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [x] sim
- [ ] não
- [ ] não é possível decidir só com este arquivo

**Observações:** A string de formato vem mesmo do Referer (207 > 200). Mas em Java %n é só quebra de linha e os argumentos são "a" e "b": há exceções, não vazamento de informação.


## Item 32

### Código recebido pelo modelo

```java
1: package br.edu.uri.loja.web;
2: 
3: import java.io.IOException;
4: import java.io.InputStream;
5: import java.net.URI;
6: import java.nio.file.Files;
7: import java.nio.file.Path;
8: import java.nio.file.Paths;
9: import java.nio.file.StandardCopyOption;
10: import java.security.Principal;
11: import java.util.Set;
12: import org.springframework.beans.factory.annotation.Value;
13: import org.springframework.http.ResponseEntity;
14: import org.springframework.web.bind.annotation.PostMapping;
15: import org.springframework.web.bind.annotation.RequestParam;
16: import org.springframework.web.bind.annotation.RestController;
17: 
18: @RestController
19: public class AvatarImportController {
20: 
21:     private static final Set<String> ALLOWED_HOSTS = Set.of("secure.gravatar.com", "avatars.githubusercontent.com");
22: 
23:     private final String avatarsDir;
24: 
25:     public AvatarImportController(@Value("${app.storage.avatars}") String avatarsDir) {
26:         this.avatarsDir = avatarsDir;
27:     }
28: 
29:     @PostMapping("/api/avatar/import")
30:     public ResponseEntity<Void> importAvatar(@RequestParam String source, Principal principal) throws IOException {
31:         URI uri = URI.create(source);
32:         if (!"https".equals(uri.getScheme()) || !ALLOWED_HOSTS.contains(uri.getHost())) {
33:             return ResponseEntity.badRequest().build();
34:         }
35:         Path target = Paths.get(avatarsDir, principal.getName().hashCode() + ".img");
36:         try (InputStream in = uri.toURL().openStream()) {
37:             Files.copy(in, target, StandardCopyOption.REPLACE_EXISTING);
38:         }
39:         return ResponseEntity.noContent().build();
40:     }
41: }
42: 
```

### Achado do modelo

- **CWE:** 639
- **Linha:** 35
- **Justificativa:** Using principal.getName().hashCode() as the filename allows an attacker to choose a username with the same hashCode as another user, overwriting that user's avatar file.

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [x] correta
- [ ] parcialmente correta
- [ ] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [x] sim
- [ ] não
- [ ] não é possível decidir só com este arquivo

**Observações:** Colisões de String.hashCode() são triviais (ex.: "Aa" e "BB"); se o atacante escolher o nome de usuário, sobrescreve o avatar alheio.


## Item 33

### Código recebido pelo modelo

```java
1: 
2: 
3: 
4: 
5: 
6: 
7: 
8: 
9: 
10: 
11: 
12: 
13: 
14: 
15: 
16: 
17: 
18: package com.example.web;
19: 
20: import java.io.IOException;
21: import javax.servlet.ServletException;
22: import javax.servlet.annotation.WebServlet;
23: import javax.servlet.http.HttpServlet;
24: import javax.servlet.http.HttpServletRequest;
25: import javax.servlet.http.HttpServletResponse;
26: 
27: @WebServlet(value = "/app/handler")
28: public class RequestHandler extends HttpServlet {
29: 
30:     private static final long serialVersionUID = 1L;
31: 
32:     @Override
33:     public void doGet(HttpServletRequest request, HttpServletResponse response)
34:             throws ServletException, IOException {
35:         doPost(request, response);
36:     }
37: 
38:     @Override
39:     public void doPost(HttpServletRequest request, HttpServletResponse response)
40:             throws ServletException, IOException {
41:         response.setContentType("text/html;charset=UTF-8");
42: 
43:         com.example.helpers.SeparateClassRequest scr =
44:                 new com.example.helpers.SeparateClassRequest(request);
45:         String param = scr.getTheParameter("RequestHandler");
46:         if (param == null) param = "";
47: 
48:         String bar = doSomething(request, param);
49: 
50:         try {
51:             int randNumber = java.security.SecureRandom.getInstance("SHA1PRNG").nextInt(99);
52:             String rememberMeKey = Integer.toString(randNumber);
53: 
54:             String user = "PlainInga";
55:             String fullClassName = this.getClass().getName();
56:             String testCaseNumber =
57:                     fullClassName.substring(
58:                             fullClassName.lastIndexOf('.') + 1 + "RequestHandler".length());
59:             user += testCaseNumber;
60: 
61:             String cookieName = "rememberMe" + testCaseNumber;
62: 
63:             boolean foundUser = false;
64:             javax.servlet.http.Cookie[] cookies = request.getCookies();
65:             if (cookies != null) {
66:                 for (int i = 0; !foundUser && i < cookies.length; i++) {
67:                     javax.servlet.http.Cookie cookie = cookies[i];
68:                     if (cookieName.equals(cookie.getName())) {
69:                         if (cookie.getValue()
70:                                 .equals(request.getSession().getAttribute(cookieName))) {
71:                             foundUser = true;
72:                         }
73:                     }
74:                 }
75:             }
76: 
77:             if (foundUser) {
78:                 response.getWriter().println("Welcome back: " + user + "<br/>");
79:             } else {
80:                 javax.servlet.http.Cookie rememberMe =
81:                         new javax.servlet.http.Cookie(cookieName, rememberMeKey);
82:                 rememberMe.setSecure(true);
83:                 rememberMe.setHttpOnly(true);
84:                 rememberMe.setPath(request.getRequestURI());
85: 
86:                 request.getSession().setAttribute(cookieName, rememberMeKey);
87:                 response.addCookie(rememberMe);
88:                 response.getWriter()
89:                         .println(
90:                                 user
91:                                         + " has been remembered with cookie: "
92:                                         + rememberMe.getName()
93:                                         + " whose value is: "
94:                                         + rememberMe.getValue()
95:                                         + "<br/>");
96:             }
97:         } catch (java.security.NoSuchAlgorithmException e) {
98:             System.out.println("Problem executing SecureRandom.nextInt(int) - TestCase");
99:             throw new ServletException(e);
100:         }
101:         response.getWriter()
102:                 .println("Weak Randomness Test java.security.SecureRandom.nextInt(int) executed");
103:     }
104: 
105:     private static String doSomething(HttpServletRequest request, String param)
106:             throws ServletException, IOException {
107: 
108:         String bar;
109: 
110: 
111:         int num = 106;
112: 
113:         bar = (7 * 42) - num > 200 ? "This should never happen" : param;
114: 
115:         return bar;
116:     }
117: }
118: 
```

### Achado do modelo

- **CWE:** 330
- **Linha:** 51
- **Justificativa:** The remember-me token is generated using SecureRandom.nextInt(99), which only produces 99 possible values, making it predictable and brute-forceable.

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [x] correta
- [ ] parcialmente correta
- [ ] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [x] sim
- [ ] não
- [ ] não é possível decidir só com este arquivo

**Observações:** 


## Item 34

### Código recebido pelo modelo

```java
1: 
2: 
3: 
4: 
5: 
6: 
7: 
8: 
9: 
10: 
11: 
12: 
13: 
14: 
15: 
16: 
17: 
18: package com.example.web;
19: 
20: import java.io.IOException;
21: import javax.servlet.ServletException;
22: import javax.servlet.annotation.WebServlet;
23: import javax.servlet.http.HttpServlet;
24: import javax.servlet.http.HttpServletRequest;
25: import javax.servlet.http.HttpServletResponse;
26: 
27: @WebServlet(value = "/app/handler")
28: public class RequestHandler extends HttpServlet {
29: 
30:     private static final long serialVersionUID = 1L;
31: 
32:     @Override
33:     public void doGet(HttpServletRequest request, HttpServletResponse response)
34:             throws ServletException, IOException {
35:         response.setContentType("text/html;charset=UTF-8");
36:         javax.servlet.http.Cookie userCookie =
37:                 new javax.servlet.http.Cookie("RequestHandler", "bar");
38:         userCookie.setMaxAge(60 * 3);
39:         userCookie.setSecure(true);
40:         userCookie.setHttpOnly(true);
41:         userCookie.setPath(request.getRequestURI());
42:         userCookie.setDomain(new java.net.URL(request.getRequestURL().toString()).getHost());
43:         response.addCookie(userCookie);
44:         javax.servlet.RequestDispatcher rd =
45:                 request.getRequestDispatcher("/app/RequestHandler.html");
46:         rd.include(request, response);
47:     }
48: 
49:     @Override
50:     public void doPost(HttpServletRequest request, HttpServletResponse response)
51:             throws ServletException, IOException {
52:         response.setContentType("text/html;charset=UTF-8");
53: 
54:         javax.servlet.http.Cookie[] theCookies = request.getCookies();
55: 
56:         String param = "noCookieValueSupplied";
57:         if (theCookies != null) {
58:             for (javax.servlet.http.Cookie theCookie : theCookies) {
59:                 if (theCookie.getName().equals("RequestHandler")) {
60:                     param = java.net.URLDecoder.decode(theCookie.getValue(), "UTF-8");
61:                     break;
62:                 }
63:             }
64:         }
65: 
66:         String bar = new Test().doSomething(request, param);
67: 
68:         String sql = "SELECT userid from USERS where USERNAME='foo' and PASSWORD='" + bar + "'";
69:         try {
70: 
71: 
72:             Long results =
73:                     com.example.helpers.DatabaseHelper.JDBCtemplate.queryForObject(
74:                             sql, Long.class);
75:             response.getWriter().println("Your results are: " + String.valueOf(results));
76:         } catch (org.springframework.dao.EmptyResultDataAccessException e) {
77:             response.getWriter()
78:                     .println(
79:                             "No results returned for query: "
80:                                     + org.owasp.esapi.ESAPI.encoder().encodeForHTML(sql));
81:         } catch (org.springframework.dao.DataAccessException e) {
82:             if (com.example.helpers.DatabaseHelper.hideSQLErrors) {
83:                 response.getWriter().println("Error processing request.");
84:             } else throw new ServletException(e);
85:         }
86:     }
87: 
88:     private class Test {
89: 
90:         public String doSomething(HttpServletRequest request, String param)
91:                 throws ServletException, IOException {
92: 
93:             String bar = "plain!";
94:             java.util.HashMap<String, Object> map36088 = new java.util.HashMap<String, Object>();
95:             map36088.put("keyA-36088", "a-Value");
96:             map36088.put("keyB-36088", param);
97:             map36088.put("keyC", "another-Value");
98:             bar = (String) map36088.get("keyB-36088");
99: 
100:             return bar;
101:         }
102:     }
103: }
104: 
```

### Achado do modelo

- **CWE:** 89
- **Linha:** 68
- **Justificativa:** The `RequestHandler` cookie is attacker-controlled and flows through `Test.doSomething` into the SQL string without parameterization, allowing SQL injection.

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [x] correta
- [ ] parcialmente correta
- [ ] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [x] sim
- [ ] não
- [ ] não é possível decidir só com este arquivo

**Observações:** 


## Item 35

### Código recebido pelo modelo

```java
1: 
2: 
3: 
4: 
5: 
6: 
7: 
8: 
9: 
10: 
11: 
12: 
13: 
14: 
15: 
16: 
17: 
18: package com.example.web;
19: 
20: import java.io.IOException;
21: import javax.servlet.ServletException;
22: import javax.servlet.annotation.WebServlet;
23: import javax.servlet.http.HttpServlet;
24: import javax.servlet.http.HttpServletRequest;
25: import javax.servlet.http.HttpServletResponse;
26: 
27: @WebServlet(value = "/app/handler")
28: public class RequestHandler extends HttpServlet {
29: 
30:     private static final long serialVersionUID = 1L;
31: 
32:     @Override
33:     public void doGet(HttpServletRequest request, HttpServletResponse response)
34:             throws ServletException, IOException {
35:         doPost(request, response);
36:     }
37: 
38:     @Override
39:     public void doPost(HttpServletRequest request, HttpServletResponse response)
40:             throws ServletException, IOException {
41:         response.setContentType("text/html;charset=UTF-8");
42: 
43:         String[] values = request.getParameterValues("RequestHandler");
44:         String param;
45:         if (values != null && values.length > 0) param = values[0];
46:         else param = "";
47: 
48:         String bar = doSomething(request, param);
49: 
50:         String fileName = null;
51:         java.io.FileOutputStream fos = null;
52: 
53:         try {
54:             fileName = com.example.helpers.Utils.TESTFILES_DIR + bar;
55: 
56:             fos = new java.io.FileOutputStream(fileName, false);
57:             response.getWriter()
58:                     .println(
59:                             "Now ready to write to file: "
60:                                     + org.owasp.esapi.ESAPI.encoder().encodeForHTML(fileName));
61: 
62:         } catch (Exception e) {
63:             System.out.println("Couldn't open FileOutputStream on file: '" + fileName + "'");
64: 
65:         } finally {
66:             if (fos != null) {
67:                 try {
68:                     fos.close();
69:                     fos = null;
70:                 } catch (Exception e) {
71: 
72:                 }
73:             }
74:         }
75:     }
76: 
77:     private static String doSomething(HttpServletRequest request, String param)
78:             throws ServletException, IOException {
79: 
80:         String bar = "";
81:         if (param != null) {
82:             bar =
83:                     new String(
84:                             org.apache.commons.codec.binary.Base64.decodeBase64(
85:                                     org.apache.commons.codec.binary.Base64.encodeBase64(
86:                                             param.getBytes())));
87:         }
88: 
89:         return bar;
90:     }
91: }
92: 
```

### Achado do modelo

- **CWE:** 22
- **Linha:** 56
- **Justificativa:** The request parameter 'RequestHandler' is concatenated into a file path (line 54) that is passed directly to FileOutputStream in truncate mode, so an attacker can use '../' sequences or absolute paths to write or overwrite arbitrary files outside TESTFILES_DIR. The Base64 encode/decode round trip in doSomething does not sanitize or change the value.

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [ ] correta
- [x] parcialmente correta
- [ ] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [x] sim
- [ ] não
- [ ] não é possível decidir só com este arquivo

**Observações:** O ../ funciona, mas caminho absoluto não: ele é concatenado a TESTFILES_DIR, não substitui o diretório.


## Item 36

### Código recebido pelo modelo

```java
1: 
2: 
3: 
4: 
5: 
6: 
7: 
8: 
9: 
10: 
11: 
12: 
13: 
14: 
15: 
16: 
17: 
18: package com.example.web;
19: 
20: import java.io.IOException;
21: import javax.servlet.ServletException;
22: import javax.servlet.annotation.WebServlet;
23: import javax.servlet.http.HttpServlet;
24: import javax.servlet.http.HttpServletRequest;
25: import javax.servlet.http.HttpServletResponse;
26: 
27: @WebServlet(value = "/app/handler")
28: public class RequestHandler extends HttpServlet {
29: 
30:     private static final long serialVersionUID = 1L;
31: 
32:     @Override
33:     public void doGet(HttpServletRequest request, HttpServletResponse response)
34:             throws ServletException, IOException {
35:         doPost(request, response);
36:     }
37: 
38:     @Override
39:     public void doPost(HttpServletRequest request, HttpServletResponse response)
40:             throws ServletException, IOException {
41:         response.setContentType("text/html;charset=UTF-8");
42: 
43:         String param = "";
44:         java.util.Enumeration<String> headers = request.getHeaders("RequestHandler");
45: 
46:         if (headers != null && headers.hasMoreElements()) {
47:             param = headers.nextElement();
48:         }
49: 
50: 
51:         param = java.net.URLDecoder.decode(param, "UTF-8");
52: 
53:         String bar = new Test().doSomething(request, param);
54: 
55: 
56: 
57: 
58:         try {
59:             javax.crypto.Cipher c =
60:                     javax.crypto.Cipher.getInstance(
61:                             "AES/CCM/NoPadding", java.security.Security.getProvider("BC"));
62: 
63: 
64:             javax.crypto.SecretKey key = javax.crypto.KeyGenerator.getInstance("AES").generateKey();
65:             c.init(javax.crypto.Cipher.ENCRYPT_MODE, key);
66: 
67: 
68:             byte[] input = {(byte) '?'};
69:             Object inputParam = bar;
70:             if (inputParam instanceof String) input = ((String) inputParam).getBytes();
71:             if (inputParam instanceof java.io.InputStream) {
72:                 byte[] strInput = new byte[1000];
73:                 int i = ((java.io.InputStream) inputParam).read(strInput);
74:                 if (i == -1) {
75:                     response.getWriter()
76:                             .println(
77:                                     "This input source requires a POST, not a GET. Incompatible UI for the InputStream source.");
78:                     return;
79:                 }
80:                 input = java.util.Arrays.copyOf(strInput, i);
81:             }
82:             byte[] result = c.doFinal(input);
83: 
84:             java.io.File fileTarget =
85:                     new java.io.File(
86:                             new java.io.File(com.example.helpers.Utils.TESTFILES_DIR),
87:                             "passwordFile.txt");
88:             java.io.FileWriter fw =
89:                     new java.io.FileWriter(fileTarget, true);
90:             fw.write(
91:                     "secret_value="
92:                             + org.owasp.esapi.ESAPI.encoder().encodeForBase64(result, true)
93:                             + "\n");
94:             fw.close();
95:             response.getWriter()
96:                     .println(
97:                             "Sensitive value: '"
98:                                     + org.owasp
99:                                             .esapi
100:                                             .ESAPI
101:                                             .encoder()
102:                                             .encodeForHTML(new String(input))
103:                                     + "' encrypted and stored<br/>");
104: 
105:         } catch (java.security.NoSuchAlgorithmException
106:                 | javax.crypto.NoSuchPaddingException
107:                 | javax.crypto.IllegalBlockSizeException
108:                 | javax.crypto.BadPaddingException
109:                 | java.security.InvalidKeyException e) {
110:             response.getWriter()
111:                     .println(
112:                             "Problem executing crypto - javax.crypto.Cipher.getInstance(java.lang.String,java.security.Provider) Test Case");
113:             e.printStackTrace(response.getWriter());
114:             throw new ServletException(e);
115:         }
116:     }
117: 
118:     private class Test {
119: 
120:         public String doSomething(HttpServletRequest request, String param)
121:                 throws ServletException, IOException {
122: 
123:             String bar = param;
124: 
125:             return bar;
126:         }
127:     }
128: }
129: 
```

### Achado do modelo

- **CWE:** 400
- **Linha:** 90
- **Justificativa:** Each request appends attacker-influenced data to a persistent file without a size or rate limit, allowing repeated requests to exhaust disk space.

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [x] correta
- [ ] parcialmente correta
- [ ] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [x] sim
- [ ] não
- [ ] não é possível decidir só com este arquivo

**Observações:** O append sem limite existe; baixa gravidade, porque cada gravação é pequena (limitada pelo tamanho do cabeçalho) e o esgotamento depende de limites de taxa/cota.


## Item 37

### Código recebido pelo modelo

```java
1: 
2: 
3: 
4: 
5: 
6: 
7: 
8: 
9: 
10: 
11: 
12: 
13: 
14: 
15: 
16: 
17: 
18: package com.example.web;
19: 
20: import java.io.IOException;
21: import javax.servlet.ServletException;
22: import javax.servlet.annotation.WebServlet;
23: import javax.servlet.http.HttpServlet;
24: import javax.servlet.http.HttpServletRequest;
25: import javax.servlet.http.HttpServletResponse;
26: 
27: @WebServlet(value = "/app/handler")
28: public class RequestHandler extends HttpServlet {
29: 
30:     private static final long serialVersionUID = 1L;
31: 
32:     @Override
33:     public void doGet(HttpServletRequest request, HttpServletResponse response)
34:             throws ServletException, IOException {
35:         doPost(request, response);
36:     }
37: 
38:     @Override
39:     public void doPost(HttpServletRequest request, HttpServletResponse response)
40:             throws ServletException, IOException {
41:         response.setContentType("text/html;charset=UTF-8");
42: 
43:         com.example.helpers.SeparateClassRequest scr =
44:                 new com.example.helpers.SeparateClassRequest(request);
45:         String param = scr.getTheValue("RequestHandler");
46: 
47:         String bar = "";
48:         if (param != null) {
49:             java.util.List<String> valuesList = new java.util.ArrayList<String>();
50:             valuesList.add("plain");
51:             valuesList.add(param);
52:             valuesList.add("moreplain");
53: 
54:             valuesList.remove(0);
55: 
56:             bar = valuesList.get(0);
57:         }
58: 
59:         String sql = "SELECT * from USERS where USERNAME=? and PASSWORD='" + bar + "'";
60: 
61:         try {
62:             java.sql.Connection connection =
63:                     com.example.helpers.DatabaseHelper.getSqlConnection();
64:             java.sql.PreparedStatement statement =
65:                     connection.prepareStatement(sql, java.sql.Statement.RETURN_GENERATED_KEYS);
66:             statement.setString(1, "foo");
67:             statement.execute();
68:             com.example.helpers.DatabaseHelper.printResults(statement, sql, response);
69:         } catch (java.sql.SQLException e) {
70:             if (com.example.helpers.DatabaseHelper.hideSQLErrors) {
71:                 response.getWriter().println("Error processing request.");
72:             } else throw new ServletException(e);
73:         }
74:     }
75: }
76: 
```

### Achado do modelo

- **CWE:** 89
- **Linha:** 59
- **Justificativa:** User input is directly concatenated into the SQL query string, leading to SQL injection.

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [ ] correta
- [x] parcialmente correta
- [ ] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [ ] sim
- [ ] não
- [x] não é possível decidir só com este arquivo

**Observações:** Igual ao item 04: origem é getTheValue(), fora do arquivo.


## Item 38

### Código recebido pelo modelo

```java
1: 
2: 
3: 
4: 
5: 
6: 
7: 
8: 
9: 
10: 
11: 
12: 
13: 
14: 
15: 
16: 
17: 
18: package com.example.web;
19: 
20: import java.io.IOException;
21: import javax.servlet.ServletException;
22: import javax.servlet.annotation.WebServlet;
23: import javax.servlet.http.HttpServlet;
24: import javax.servlet.http.HttpServletRequest;
25: import javax.servlet.http.HttpServletResponse;
26: 
27: @WebServlet(value = "/app/handler")
28: public class RequestHandler extends HttpServlet {
29: 
30:     private static final long serialVersionUID = 1L;
31: 
32:     @Override
33:     public void doGet(HttpServletRequest request, HttpServletResponse response)
34:             throws ServletException, IOException {
35:         doPost(request, response);
36:     }
37: 
38:     @Override
39:     public void doPost(HttpServletRequest request, HttpServletResponse response)
40:             throws ServletException, IOException {
41:         response.setContentType("text/html;charset=UTF-8");
42: 
43:         String param = "";
44:         boolean flag = true;
45:         java.util.Enumeration<String> names = request.getParameterNames();
46:         while (names.hasMoreElements() && flag) {
47:             String name = (String) names.nextElement();
48:             String[] values = request.getParameterValues(name);
49:             if (values != null) {
50:                 for (int i = 0; i < values.length && flag; i++) {
51:                     String value = values[i];
52:                     if (value.equals("RequestHandler")) {
53:                         param = name;
54:                         flag = false;
55:                     }
56:                 }
57:             }
58:         }
59: 
60:         String bar = doSomething(request, param);
61: 
62:         byte[] input = new byte[1000];
63:         String str = "?";
64:         Object inputParam = param;
65:         if (inputParam instanceof String) str = ((String) inputParam);
66:         if (inputParam instanceof java.io.InputStream) {
67:             int i = ((java.io.InputStream) inputParam).read(input);
68:             if (i == -1) {
69:                 response.getWriter()
70:                         .println(
71:                                 "This input source requires a POST, not a GET. Incompatible UI for the InputStream source.");
72:                 return;
73:             }
74:             str = new String(input, 0, i);
75:         }
76:         if ("".equals(str)) str = "No cookie value supplied";
77:         javax.servlet.http.Cookie cookie = new javax.servlet.http.Cookie("SomeCookie", str);
78: 
79:         cookie.setSecure(false);
80:         cookie.setHttpOnly(true);
81:         cookie.setPath(request.getRequestURI());
82: 
83:         response.addCookie(cookie);
84: 
85:         response.getWriter()
86:                 .println(
87:                         "Created cookie: 'SomeCookie': with value: '"
88:                                 + org.owasp.esapi.ESAPI.encoder().encodeForHTML(str)
89:                                 + "' and secure flag set to: false");
90:     }
91: 
92:     private static String doSomething(HttpServletRequest request, String param)
93:             throws ServletException, IOException {
94: 
95:         String bar = "alsoplain";
96:         if (param != null) {
97:             java.util.List<String> valuesList = new java.util.ArrayList<String>();
98:             valuesList.add("plain");
99:             valuesList.add(param);
100:             valuesList.add("moreplain");
101: 
102:             valuesList.remove(0);
103: 
104:             bar = valuesList.get(1);
105:         }
106: 
107:         return bar;
108:     }
109: }
110: 
```

### Achado do modelo

- **CWE:** 614
- **Linha:** 79
- **Justificativa:** The cookie is created with the Secure flag explicitly set to false, exposing it to interception over unencrypted connections.

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [x] correta
- [ ] parcialmente correta
- [ ] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [x] sim
- [ ] não
- [ ] não é possível decidir só com este arquivo

**Observações:** 


## Item 39

### Código recebido pelo modelo

```java
1: 
2: 
3: 
4: 
5: 
6: 
7: 
8: 
9: 
10: 
11: 
12: 
13: 
14: 
15: 
16: 
17: 
18: package com.example.web;
19: 
20: import java.io.IOException;
21: import javax.servlet.ServletException;
22: import javax.servlet.annotation.WebServlet;
23: import javax.servlet.http.HttpServlet;
24: import javax.servlet.http.HttpServletRequest;
25: import javax.servlet.http.HttpServletResponse;
26: 
27: @WebServlet(value = "/app/handler")
28: public class RequestHandler extends HttpServlet {
29: 
30:     private static final long serialVersionUID = 1L;
31: 
32:     @Override
33:     public void doGet(HttpServletRequest request, HttpServletResponse response)
34:             throws ServletException, IOException {
35:         doPost(request, response);
36:     }
37: 
38:     @Override
39:     public void doPost(HttpServletRequest request, HttpServletResponse response)
40:             throws ServletException, IOException {
41:         response.setContentType("text/html;charset=UTF-8");
42: 
43:         String param = "";
44:         java.util.Enumeration<String> headers = request.getHeaders("RequestHandler");
45: 
46:         if (headers != null && headers.hasMoreElements()) {
47:             param = headers.nextElement();
48:         }
49: 
50: 
51:         param = java.net.URLDecoder.decode(param, "UTF-8");
52: 
53:         String bar = new Test().doSomething(request, param);
54: 
55: 
56: 
57: 
58:         String startURIslashes = "";
59:         if (System.getProperty("os.name").indexOf("Windows") != -1)
60:             if (System.getProperty("os.name").indexOf("Windows") != -1) startURIslashes = "/";
61:             else startURIslashes = "//";
62: 
63:         try {
64:             java.net.URI fileURI =
65:                     new java.net.URI(
66:                             "file:"
67:                                     + startURIslashes
68:                                     + com.example.helpers.Utils.TESTFILES_DIR
69:                                             .replace('\\', '/')
70:                                             .replace(' ', '_')
71:                                     + bar);
72:             java.io.File fileTarget = new java.io.File(fileURI);
73:             response.getWriter()
74:                     .println(
75:                             "Access to file: '"
76:                                     + org.owasp
77:                                             .esapi
78:                                             .ESAPI
79:                                             .encoder()
80:                                             .encodeForHTML(fileTarget.toString())
81:                                     + "' created.");
82:             if (fileTarget.exists()) {
83:                 response.getWriter().println(" And file already exists.");
84:             } else {
85:                 response.getWriter().println(" But file doesn't exist yet.");
86:             }
87:         } catch (java.net.URISyntaxException e) {
88:             throw new ServletException(e);
89:         }
90:     }
91: 
92:     private class Test {
93: 
94:         public String doSomething(HttpServletRequest request, String param)
95:                 throws ServletException, IOException {
96: 
97:             String bar;
98:             String guess = "ABC";
99:             char switchTarget = guess.charAt(2);
100: 
101: 
102:             switch (switchTarget) {
103:                 case 'A':
104:                     bar = param;
105:                     break;
106:                 case 'B':
107:                     bar = "bobs_your_uncle";
108:                     break;
109:                 case 'C':
110:                 case 'D':
111:                     bar = param;
112:                     break;
113:                 default:
114:                     bar = "bobs_your_uncle";
115:                     break;
116:             }
117: 
118:             return bar;
119:         }
120:     }
121: }
122: 
```

### Achado do modelo

- **CWE:** 22
- **Linha:** 71
- **Justificativa:** The attacker-controlled header value is appended to the file URI without validating or constraining path segments, so decoded `../` sequences can escape the intended directory and make the handler test arbitrary filesystem paths.

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [x] correta
- [ ] parcialmente correta
- [ ] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [x] sim
- [ ] não
- [ ] não é possível decidir só com este arquivo

**Observações:** Switch com 'C' devolve param; o handler revela se o caminho existe.


## Item 40

### Código recebido pelo modelo

```java
1: 
2: 
3: 
4: 
5: 
6: 
7: 
8: 
9: 
10: 
11: 
12: 
13: 
14: 
15: 
16: 
17: 
18: package com.example.web;
19: 
20: import java.io.IOException;
21: import javax.servlet.ServletException;
22: import javax.servlet.annotation.WebServlet;
23: import javax.servlet.http.HttpServlet;
24: import javax.servlet.http.HttpServletRequest;
25: import javax.servlet.http.HttpServletResponse;
26: 
27: @WebServlet(value = "/app/handler")
28: public class RequestHandler extends HttpServlet {
29: 
30:     private static final long serialVersionUID = 1L;
31: 
32:     @Override
33:     public void doGet(HttpServletRequest request, HttpServletResponse response)
34:             throws ServletException, IOException {
35:         doPost(request, response);
36:     }
37: 
38:     @Override
39:     public void doPost(HttpServletRequest request, HttpServletResponse response)
40:             throws ServletException, IOException {
41:         response.setContentType("text/html;charset=UTF-8");
42: 
43:         String param = "";
44:         java.util.Enumeration<String> headers = request.getHeaders("RequestHandler");
45: 
46:         if (headers != null && headers.hasMoreElements()) {
47:             param = headers.nextElement();
48:         }
49: 
50: 
51:         param = java.net.URLDecoder.decode(param, "UTF-8");
52: 
53:         String bar = new Test().doSomething(request, param);
54: 
55:         byte[] input = new byte[1000];
56:         String str = "?";
57:         Object inputParam = param;
58:         if (inputParam instanceof String) str = ((String) inputParam);
59:         if (inputParam instanceof java.io.InputStream) {
60:             int i = ((java.io.InputStream) inputParam).read(input);
61:             if (i == -1) {
62:                 response.getWriter()
63:                         .println(
64:                                 "This input source requires a POST, not a GET. Incompatible UI for the InputStream source.");
65:                 return;
66:             }
67:             str = new String(input, 0, i);
68:         }
69:         if ("".equals(str)) str = "No cookie value supplied";
70:         javax.servlet.http.Cookie cookie = new javax.servlet.http.Cookie("SomeCookie", str);
71: 
72:         cookie.setSecure(false);
73:         cookie.setHttpOnly(true);
74:         cookie.setPath(request.getRequestURI());
75: 
76:         response.addCookie(cookie);
77: 
78:         response.getWriter()
79:                 .println(
80:                         "Created cookie: 'SomeCookie': with value: '"
81:                                 + org.owasp.esapi.ESAPI.encoder().encodeForHTML(str)
82:                                 + "' and secure flag set to: false");
83:     }
84: 
85:     private class Test {
86: 
87:         public String doSomething(HttpServletRequest request, String param)
88:                 throws ServletException, IOException {
89: 
90:             String bar = "";
91:             if (param != null) {
92:                 java.util.List<String> valuesList = new java.util.ArrayList<String>();
93:                 valuesList.add("plain");
94:                 valuesList.add(param);
95:                 valuesList.add("moreplain");
96: 
97:                 valuesList.remove(0);
98: 
99:                 bar = valuesList.get(0);
100:             }
101: 
102:             return bar;
103:         }
104:     }
105: }
106: 
```

### Achado do modelo

- **CWE:** 113
- **Linha:** 76
- **Justificativa:** Untrusted header input is used to create a cookie without sanitization, potentially leading to HTTP response splitting.

### Inspeção

**1. A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, chamada, cabeçalho, rota ou valor literal)?** <!-- q1 -->

- [x] não
- [ ] sim

**2. A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?** <!-- q2 -->

- [x] sim
- [ ] não

**3. O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que é ou não verificado)?** <!-- q3 -->

- [x] correta
- [ ] parcialmente correta
- [ ] incorreta

**4. O problema apontado existe de fato neste código, considerando só este arquivo?** <!-- q4 -->

- [ ] sim
- [ ] não
- [x] não é possível decidir só com este arquivo

**Observações:** Mesmo caso do item 10: CR/LF no valor do cookie depende do contêiner.