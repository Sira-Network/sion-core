import { AppRegistry } from "react-native";
import { name as appName } from "./app.json";
import { CivicMobileApp } from "./src/App";

AppRegistry.registerComponent(appName, () => CivicMobileApp);
