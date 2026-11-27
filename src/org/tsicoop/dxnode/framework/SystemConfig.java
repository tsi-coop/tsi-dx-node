package org.tsicoop.dxnode.framework;

import jakarta.servlet.ServletContext;
import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;

import java.io.*;
import java.util.HashMap;
import java.util.Properties;


public class SystemConfig {
    private static Properties appConfig;
    private static Properties schemaConfig;
    private static Properties processorConfig;

    private static HashMap<String,JSONObject> jsonTemplateCache = new HashMap<String,JSONObject>();

    private static ServletContext appCtx;

    private static byte[] masterAESKey;

    public static void loadProcessors(ServletContext ctx) {
       if (processorConfig == null) {
            processorConfig = new Properties();
            try {
                processorConfig.load(ctx.getResourceAsStream("/WEB-INF/_processor.tsi"));
            } catch (IOException ex) {
                ex.printStackTrace();
            }
            System.out.println("Loaded _processor.tsi");
        }
    }

    public static void loadAppConfig(ServletContext ctx) {
        appCtx = ctx;
        if (appConfig == null) {
            appConfig = new Properties();
        }
        System.out.println("DB:"+System.getenv("POSTGRES_DB"));
        configureDb(System.getenv("POSTGRES_HOST"), System.getenv("POSTGRES_DB"),
                    System.getenv("POSTGRES_USER"), System.getenv("POSTGRES_PASSWD"));
    }

    /**
     * Sets the database connection settings. {@code loadAppConfig} calls this with the environment;
     * tests call it to point the pool at an embedded database. {@code host} is the JDBC URL prefix
     * (for example {@code jdbc:postgresql://localhost:5432}).
     */
    public static void configureDb(String host, String name, String user, String password) {
        if (appConfig == null) appConfig = new Properties();
        appConfig.setProperty("framework.db.name", name);
        appConfig.setProperty("framework.db.user", user);
        appConfig.setProperty("framework.db.password", password);
        appConfig.setProperty("framework.db.host", host);
    }

    public static Properties getAppConfig() {
        return appConfig;
    }
    public static Properties getSchema() { return schemaConfig;}

    public static Properties getProcessorConfig(){
        return processorConfig;
    }

    private static ServletContext getAppCtx(){
        return appCtx;
    }

    public static JSONObject readJSONTemplate(String filePath) {
        JSONParser parser = new JSONParser();
        JSONObject jsonObject = new JSONObject();
        StringBuffer buff = new StringBuffer();
        if(jsonTemplateCache.get(filePath) != null){
            jsonObject =  (JSONObject) jsonTemplateCache.get(filePath);
        }
        else {
            try {
                InputStream inputStream = SystemConfig.getAppCtx().getResourceAsStream(filePath);
                if (inputStream != null) {
                    try (InputStreamReader isReader = new InputStreamReader(inputStream);
                         BufferedReader reader = new BufferedReader(isReader)) { // BufferedReader for efficient line reading
                        String line;
                        while ((line = reader.readLine()) != null) {
                            buff.append(line);
                        }
                    } catch (Exception e) {
                        System.err.println("Error reading stream: " + e.getMessage());
                    }
                }

                jsonObject = (JSONObject) parser.parse(buff.toString());
                jsonTemplateCache.put(filePath,jsonObject);
            } catch (Exception e) {
                System.err.println("Error reading JSON file from path " + filePath + ": " + e.getMessage());
            }
        }
        return jsonObject;
    }
}
