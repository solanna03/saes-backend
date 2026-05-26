from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
import bcrypt
from pydantic import BaseModel
from typing import Optional, List, Dict, Any

import models
from database import engine, get_db

models.Base.metadata.create_all(bind=engine)

app = FastAPI()

# Allow CORS for local testing
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

def get_password_hash(password: str) -> str:
    # Hash password using bcrypt directly
    salt = bcrypt.gensalt()
    hashed = bcrypt.hashpw(password.encode('utf-8'), salt)
    return hashed.decode('utf-8')

def verify_password(plain_password: str, hashed_password: str) -> bool:
    # Verify using bcrypt directly
    return bcrypt.checkpw(plain_password.encode('utf-8'), hashed_password.encode('utf-8'))

# Pydantic models for validation
class UserCreate(BaseModel):
    firstName: str
    lastName: str
    username: str
    email: str
    password: str

class UserLogin(BaseModel):
    identifier: str # can be username or email
    password: str

class PasswordReset(BaseModel):
    email: str
    newPassword: str

class DashboardDataUpdate(BaseModel):
    data: Dict[str, Any]

# API Endpoints
@app.post("/api/signup")
def create_user(user: UserCreate, db: Session = Depends(get_db)):
    db_user = db.query(models.User).filter((models.User.email == user.email) | (models.User.username == user.username)).first()
    if db_user or user.email == "admin@sanantonioes.edu.ph":
        raise HTTPException(status_code=400, detail="Account already exists")
    
    hashed_password = get_password_hash(user.password)
    db_user = models.User(
        name=f"{user.firstName} {user.lastName}",
        username=user.username,
        email=user.email,
        password_hash=hashed_password,
        role="student"
    )
    db.add(db_user)
    db.commit()
    db.refresh(db_user)
    return {"message": "Account created successfully"}

@app.post("/api/login")
def login(user: UserLogin, db: Session = Depends(get_db)):
    # Demo admin login
    if user.identifier in ["admin", "admin@sanantonioes.edu.ph"]:
        # Verify if it's the default demo pass or overridden
        admin_user = db.query(models.User).filter(models.User.email == "admin@sanantonioes.edu.ph").first()
        
        if admin_user:
            if not verify_password(user.password, admin_user.password_hash):
                raise HTTPException(status_code=400, detail="Incorrect password")
        elif user.password != "admin123":
             raise HTTPException(status_code=400, detail="Incorrect password")
             
        return {
            "name": "Demo User" if not admin_user else admin_user.name,
            "email": "admin@sanantonioes.edu.ph",
            "role": "admin"
        }

    # Normal user login
    db_user = db.query(models.User).filter(
        (models.User.email == user.identifier) | (models.User.username == user.identifier)
    ).first()
    
    if not db_user:
        raise HTTPException(status_code=400, detail="Invalid credentials")
    
    if not verify_password(user.password, db_user.password_hash):
        raise HTTPException(status_code=400, detail="Incorrect password")
        
    return {
        "name": db_user.name,
        "email": db_user.email,
        "role": db_user.role
    }

@app.post("/api/reset-password")
def reset_password(req: PasswordReset, db: Session = Depends(get_db)):
    if req.email == "admin@sanantonioes.edu.ph":
         # Admin reset
         db_user = db.query(models.User).filter(models.User.email == req.email).first()
         if not db_user:
             # Create admin user if it doesn't exist yet to save new password
             db_user = models.User(
                 name="Demo User",
                 username="admin",
                 email="admin@sanantonioes.edu.ph",
                 password_hash=get_password_hash(req.newPassword),
                 role="admin"
             )
             db.add(db_user)
         else:
             if verify_password(req.newPassword, db_user.password_hash):
                 raise HTTPException(status_code=400, detail="Please choose a different password.")
             db_user.password_hash = get_password_hash(req.newPassword)
         db.commit()
         return {"message": "Password reset successfully"}
         
    db_user = db.query(models.User).filter(models.User.email == req.email).first()
    if not db_user:
        raise HTTPException(status_code=404, detail="No account found with this email address.")
        
    if verify_password(req.newPassword, db_user.password_hash):
        raise HTTPException(status_code=400, detail="Please choose a different password.")
        
    db_user.password_hash = get_password_hash(req.newPassword)
    db.commit()
    return {"message": "Password reset successfully"}


@app.get("/api/dashboard")
def get_dashboard_data(db: Session = Depends(get_db)):
    db_data = db.query(models.DashboardData).first()
    if not db_data:
        # Return default structure if nothing saved yet
        return None
    return db_data.data

@app.put("/api/dashboard")
def update_dashboard_data(req: DashboardDataUpdate, db: Session = Depends(get_db)):
    db_data = db.query(models.DashboardData).first()
    if not db_data:
        db_data = models.DashboardData(data=req.data)
        db.add(db_data)
    else:
        db_data.data = req.data
        
    db.commit()
    return {"message": "Data saved successfully"}
