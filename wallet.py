import os,json,time,hashlib
from datetime import datetime
from eth_account import Account
from eth_account.messages import encode_defunct

class OWSVault:
    def __init__(self):
        self.vault_path="vault.json"
        self.audit_log=[]
        self.policies={"max_tx_amount":100,"daily_limit":500}
        self.daily_spent=0
        self.accounts={}
        if os.path.exists(self.vault_path):
            data=json.load(open(self.vault_path))
            self.accounts=data.get("accounts",{})
            self.audit_log=data.get("audit_log",[])
        print(f"OWS Vault ready - {len(self.accounts)} accounts")
    def save(self):
        json.dump({"standard":"OpenWallet Standard v1.0","accounts":self.accounts,"policies":self.policies,"audit_log":self.audit_log[-100:]},open(self.vault_path,"w"),indent=2)
    def audit(self,actor,action,data,status="success"):
        e={"timestamp":datetime.utcnow().isoformat()+"Z","actor":actor,"action":action,"data":data,"status":status,"hash":hashlib.sha256(f"{time.time()}{action}".encode()).hexdigest()[:16]}
        self.audit_log.append(e)
        self.save()
        return e
    def create_account(self,chain="evm",label="primary"):
        acc=Account.create()
        aid=f"{chain}_{label}_{int(time.time())}"
        self.accounts[aid]={"id":aid,"chain":chain,"label":label,"address":acc.address,"private_key":acc.key.hex(),"created":datetime.utcnow().isoformat()}
        self.audit("OWS","account_created",{"address":acc.address})
        print(f"Account: {acc.address}")
        return aid,acc.address
    def list_accounts(self):
        return [{"id":k,"address":v["address"],"chain":v["chain"]} for k,v in self.accounts.items()]
    def check_policy(self,amount):
        if amount>self.policies["max_tx_amount"]:
            self.audit("POLICY","blocked",{"amount":amount},"failed")
            return False,"Amount too high"
        if self.daily_spent+amount>self.policies["daily_limit"]:
            self.audit("POLICY","blocked",{"daily":self.daily_spent},"failed")
            return False,"Daily limit reached"
        self.audit("POLICY","approved",{"amount":amount})
        return True,"OK"
    def sign(self,aid,msg):
        acc=self.accounts.get(aid)
        if not acc:return None
        signed=Account.sign_message(encode_defunct(text=msg),private_key=acc["private_key"])
        self.audit("OWS","signed",{"msg":msg[:30]})
        return signed.signature.hex()
    def record_tx(self,aid,amount,currency,to,tx_type):
        self.daily_spent+=amount
        return self.audit("OWS","tx_recorded",{"amount":amount,"currency":currency,"to":to,"type":tx_type})

class OWSAgent:
    def __init__(self):
        self.vault=OWSVault()
        self.aid=None
        self.address=None
    def setup(self):
        accs=self.vault.list_accounts()
        if accs:
            self.aid=accs[0]["id"]
            self.address=accs[0]["address"]
        else:
            self.aid,self.address=self.vault.create_account()
        print(f"Agent ready: {self.address}")
        return self.address
    def transact(self,amount,currency,to,tx_type):
        ok,msg=self.vault.check_policy(amount)
        if not ok:return {"status":"blocked","reason":msg}
        sig=self.vault.sign(self.aid,f"{tx_type}:{amount}{currency}")
        self.vault.record_tx(self.aid,amount,currency,to,tx_type)
        return {"status":"approved","amount":amount,"currency":currency,"sig":sig[:20]+"..."}
    def status(self):
        return {"address":self.address,"daily_spent":self.vault.daily_spent,"audit_count":len(self.vault.audit_log),"accounts":self.vault.list_accounts()}

if __name__=="__main__":
    a=OWSAgent()
    a.setup()
    r=a.transact(30,"ETH","0x35304F58B9047eDB5FcfcFc59Ad0E7E38cfedD4c","DCA_BUY")
    print(f"Result: {r}")
    print(f"Status: {a.status()}")
    print("OWS Agent working!")
